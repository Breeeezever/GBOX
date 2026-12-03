package web

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"vpskit/internal/model"
)

const maxTLSFileBytes = 1 << 20

type certificateCache struct {
	mu                sync.Mutex
	paths             model.Paths
	domains           []string
	current           *tls.Certificate
	certHash, keyHash [sha256.Size]byte
}

func newCertificateCache(p model.Paths, domains []string) (*certificateCache, error) {
	cache := &certificateCache{paths: p, domains: append([]string(nil), domains...)}
	if err := cache.reload(); err != nil {
		return nil, err
	}
	return cache, nil
}

func (c *certificateCache) config() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: c.getCertificate,
	}
}

func (c *certificateCache) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Read both files on each handshake, then reuse the parsed immutable pair
	// when unchanged. There is no reload goroutine or renewal timer. A partial
	// replacement, missing file, or invalid new pair preserves the valid cache.
	err := c.reload()
	if c.current == nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(c.current.Leaf.NotBefore) || !now.Before(c.current.Leaf.NotAfter) {
		return nil, fmt.Errorf("web: cached certificate is outside its validity period")
	}
	return c.current, nil
}

// reload is called under mu after construction. Only a fully validated pair
// replaces current, so concurrent handshakes never observe a mixed pair.
func (c *certificateCache) reload() error {
	certPEM, err := readTLSFile(c.paths.Cert())
	if err != nil {
		return fmt.Errorf("web: read certificate: %w", err)
	}
	keyPEM, err := readTLSFile(c.paths.Key())
	if err != nil {
		return fmt.Errorf("web: read certificate key: %w", err)
	}
	certHash, keyHash := sha256.Sum256(certPEM), sha256.Sum256(keyPEM)
	if c.current != nil && certHash == c.certHash && keyHash == c.keyHash {
		return nil
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("web: certificate and key do not form a valid pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("web: parse certificate")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return fmt.Errorf("web: certificate is outside its validity period")
	}
	for _, domain := range c.domains {
		if err := leaf.VerifyHostname(domain); err != nil {
			return fmt.Errorf("web: certificate does not cover a required web domain")
		}
	}
	if len(leaf.ExtKeyUsage) > 0 {
		serverAuth := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageAny || usage == x509.ExtKeyUsageServerAuth {
				serverAuth = true
			}
		}
		if !serverAuth {
			return fmt.Errorf("web: certificate is not valid for server authentication")
		}
	}
	pair.Leaf = leaf
	c.current, c.certHash, c.keyHash = &pair, certHash, keyHash
	return nil
}

func readTLSFile(name string) ([]byte, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxTLSFileBytes {
		return nil, fmt.Errorf("TLS file must be a regular file no larger than 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTLSFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTLSFileBytes {
		return nil, fmt.Errorf("TLS file exceeds 1 MiB")
	}
	return data, nil
}
