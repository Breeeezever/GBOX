// Package cert provisions and validates the TLS material used by vpskit.
package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"vpskit/internal/model"
)

const stagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"

// Options configures provisioning. Zero values select production endpoints,
// bounded network operations, and the system DNS resolver. Endpoint and resolver
// overrides permit a completely local ACME/Cloudflare test environment.
type Options struct {
	Token              string
	Staging            bool
	DirectoryURL       string
	CloudflareAPI      string
	HTTPClient         *http.Client
	LookupTXT          func(context.Context, string) ([]string, error)
	PropagationTimeout time.Duration
	PollInterval       time.Duration
}

// One process may have several callers (renewal and configuration). The caller's
// management lock is responsible for serialization between separate processes.
var certificateGate = make(chan struct{}, 1)

func lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case certificateGate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func unlock() { <-certificateGate }

// Ensure reuses a matching pair with more than 30 days remaining, or issues an
// ECDSA certificate using DNS01. In files mode it only validates supplied files.
func Ensure(ctx context.Context, s *model.State, p model.Paths, o Options) error {
	if s == nil {
		return errors.New("certificate state is nil")
	}
	if !model.NeedsCert(s) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if err := lock(ctx); err != nil {
		return err
	}
	defer unlock()
	if err := recoverPair(p); err != nil {
		return err
	}
	names, err := requiredNames(s)
	if err != nil {
		return err
	}
	switch s.CertificateMode {
	case "files":
		_, err = loadAndValidate(p, names, time.Now(), 0)
		return err
	case "cloudflare":
	default:
		return fmt.Errorf("unsupported certificate mode %q", s.CertificateMode)
	}
	if _, err := loadAndValidate(p, names, time.Now(), 30*24*time.Hour); err == nil {
		return nil
	}
	email, err := mail.ParseAddress(s.Email)
	if err != nil || email.Address != s.Email || !strings.Contains(s.Email, "@") {
		return errors.New("a valid ACME email address is required")
	}
	token, err := readToken(p, o.Token)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := validDNSIdentifier(name); err != nil {
			return err
		}
	}
	client := boundedClient(o.HTTPClient)
	cf, err := newCloudflare(o.CloudflareAPI, token, client)
	if err != nil {
		return err
	}
	directory := o.DirectoryURL
	if directory == "" {
		directory = acme.LetsEncryptURL
		if o.Staging {
			directory = stagingDirectory
		}
	}
	account, err := accountKey(p, directory)
	if err != nil {
		return err
	}
	ac := &acme.Client{Key: account, DirectoryURL: directory, HTTPClient: client, UserAgent: "vpskit"}
	// Re-registering the same account key recovers the existing ACME account.
	if _, err := ac.Register(ctx, &acme.Account{Contact: []string{"mailto:" + email.Address}}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("register ACME account: %w", err)
	}
	chain, key, err := issue(ctx, ac, cf, names, o)
	if err != nil {
		return err
	}
	if _, err := validatePEM(chain, key, names, time.Now(), 0); err != nil {
		return fmt.Errorf("issued TLS pair rejected: %w", err)
	}
	return activatePair(p, chain, key)
}

// Validate checks required DNS/IP names, validity dates, server usage, and the
// certificate/private-key match. It also recovers an interrupted activation.
func Validate(s *model.State, p model.Paths) error {
	if s == nil {
		return errors.New("certificate state is nil")
	}
	if !model.NeedsCert(s) {
		return nil
	}
	if err := lock(context.Background()); err != nil {
		return err
	}
	defer unlock()
	if err := recoverPair(p); err != nil {
		return err
	}
	names, err := requiredNames(s)
	if err != nil {
		return err
	}
	_, err = loadAndValidate(p, names, time.Now(), 0)
	return err
}

// Expiry returns the leaf certificate's NotAfter time after checking its key.
func Expiry(p model.Paths) (time.Time, error) {
	if err := lock(context.Background()); err != nil {
		return time.Time{}, err
	}
	defer unlock()
	if err := recoverPair(p); err != nil {
		return time.Time{}, err
	}
	chain, err := readRegular(p.Cert(), maxPEMSize)
	if err != nil {
		return time.Time{}, fmt.Errorf("read certificate: %w", err)
	}
	key, err := readRegular(p.Key(), maxPEMSize)
	if err != nil {
		return time.Time{}, fmt.Errorf("read private key: %w", err)
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid TLS pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("parse leaf certificate: %w", err)
	}
	return leaf.NotAfter, nil
}

func certificateNames(s *model.State) []string {
	var names []string
	seen := make(map[string]bool)
	for _, name := range model.CertDomains(s) {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name != "" && !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	return names
}

func requiredNames(s *model.State) ([]string, error) {
	for kind, node := range s.Nodes {
		if node == nil || !node.Enabled {
			continue
		}
		switch kind {
		case "ws":
			if strings.TrimSpace(node.Host) == "" {
				return nil, errors.New("enabled WS node requires a certificate hostname")
			}
		case "hy2":
			if strings.TrimSpace(s.Domain) == "" {
				return nil, errors.New("enabled HY2 node requires a certificate domain")
			}
		case "reality", "anytls":
			if model.EffectiveTarget(s, kind).Mode == "self" && strings.TrimSpace(s.Domain) == "" {
				return nil, errors.New("self target requires a certificate domain")
			}
		}
	}
	names := certificateNames(s)
	if len(names) == 0 {
		return nil, errors.New("certificate is required but has no domain names")
	}
	return names, nil
}

func loadAndValidate(p model.Paths, names []string, now time.Time, remaining time.Duration) (*x509.Certificate, error) {
	chain, err := readRegular(p.Cert(), maxPEMSize)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	key, err := readRegular(p.Key(), maxPEMSize)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	return validatePEM(chain, key, names, now, remaining)
}

func validatePEM(chain, key []byte, names []string, now time.Time, remaining time.Duration) (*x509.Certificate, error) {
	pair, err := validatedPair(chain, key, names, now, remaining)
	if err != nil {
		return nil, err
	}
	return pair.Leaf, nil
}

// ValidatePair applies the same key, name, validity and TLS-purpose checks used
// during provisioning to hot-reloaded material. It does not establish CA trust.
func ValidatePair(chain, key []byte, names []string, now time.Time) (*tls.Certificate, error) {
	return validatedPair(chain, key, names, now, 0)
}

func validatedPair(chain, key []byte, names []string, now time.Time, remaining time.Duration) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	switch leaf.PublicKey.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return nil, errors.New("TLS certificate must use an RSA or ECDSA key")
	}
	if now.Before(leaf.NotBefore) {
		return nil, errors.New("TLS certificate is not yet valid")
	}
	if !leaf.NotAfter.After(now.Add(remaining)) {
		return nil, errors.New("TLS certificate has expired or requires renewal")
	}
	if len(leaf.UnhandledCriticalExtensions) > 0 {
		return nil, errors.New("TLS certificate contains an unsupported critical extension")
	}
	if leaf.IsCA {
		return nil, errors.New("TLS leaf certificate is a CA certificate")
	}
	if len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0 {
		server := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				server = true
			}
		}
		if !server {
			return nil, errors.New("TLS certificate does not permit server authentication")
		}
	}
	for _, name := range names {
		if err := leaf.VerifyHostname(name); err != nil {
			return nil, fmt.Errorf("certificate does not cover %q: %w", name, err)
		}
	}
	pair.Leaf = leaf
	return &pair, nil
}

func boundedClient(input *http.Client) *http.Client {
	c := http.Client{}
	if input != nil {
		c = *input
	}
	if c.Timeout <= 0 || c.Timeout > 30*time.Second {
		c.Timeout = 30 * time.Second
	}
	return &c
}

func accountKey(p model.Paths, directory string) (*ecdsa.PrivateKey, error) {
	sum := sha256.Sum256([]byte(directory))
	path := filepath.Join(p.Etc, "acme", "account-"+hex.EncodeToString(sum[:16])+".pem")
	data, err := readRegular(path, maxPEMSize)
	if err == nil {
		if err := requirePrivate(path); err != nil {
			return nil, err
		}
		block, rest := pem.Decode(data)
		if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
			return nil, errors.New("invalid saved ACME account key")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid saved ACME account key")
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("saved ACME account key must be ECDSA")
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read ACME account key: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := atomicWrite(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		return nil, fmt.Errorf("save ACME account key: %w", err)
	}
	return key, nil
}

func issue(ctx context.Context, ac *acme.Client, cf *cloudflare, names []string, o Options) (chain, key []byte, resultErr error) {
	order, err := ac.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, nil, fmt.Errorf("create ACME order: %w", err)
	}
	var created []dnsRecord
	defer func() {
		// Cleanup must survive cancellation of the issuance context. The bound
		// applies to all deletions together and never deletes by name/content.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for i := len(created) - 1; i >= 0; i-- {
			if err := cf.remove(cleanupCtx, created[i]); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("cleanup DNS challenge: %w", err))
			}
		}
	}()
	for _, authURL := range order.AuthzURLs {
		auth, err := ac.GetAuthorization(ctx, authURL)
		if err != nil {
			return nil, nil, fmt.Errorf("get ACME authorization: %w", err)
		}
		requested := false
		for _, name := range names {
			if strings.EqualFold(strings.TrimPrefix(name, "*."), strings.TrimPrefix(auth.Identifier.Value, "*.")) {
				requested = true
				break
			}
		}
		if auth.Identifier.Type != "dns" || !requested {
			return nil, nil, errors.New("ACME authorization does not match a requested DNS name")
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		if auth.Status != acme.StatusPending {
			return nil, nil, fmt.Errorf("unexpected ACME authorization status %q", auth.Status)
		}
		var challenge *acme.Challenge
		for _, candidate := range auth.Challenges {
			if candidate.Type == "dns-01" {
				challenge = candidate
				break
			}
		}
		if challenge == nil {
			return nil, nil, errors.New("ACME server offered no DNS01 challenge")
		}
		value, err := ac.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return nil, nil, fmt.Errorf("build DNS01 record: %w", err)
		}
		domain := strings.TrimPrefix(auth.Identifier.Value, "*.")
		if err := validDNSIdentifier(domain); err != nil {
			return nil, nil, err
		}
		record, err := cf.present(ctx, domain, value)
		if err != nil {
			return nil, nil, err
		}
		created = append(created, record)
		if err := waitTXT(ctx, record.name, value, o); err != nil {
			return nil, nil, err
		}
		if _, err := ac.Accept(ctx, challenge); err != nil {
			return nil, nil, fmt.Errorf("accept ACME DNS01 challenge: %w", err)
		}
		if _, err := ac.WaitAuthorization(ctx, authURL); err != nil {
			return nil, nil, fmt.Errorf("wait for ACME authorization: %w", err)
		}
	}
	order, err = ac.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, nil, fmt.Errorf("wait for ACME order: %w", err)
	}
	certificateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, certificateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate request: %w", err)
	}
	derChain, _, err := ac.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, nil, fmt.Errorf("finalize ACME order: %w", err)
	}
	if len(derChain) == 0 {
		return nil, nil, errors.New("ACME returned an empty certificate chain")
	}
	for _, der := range derChain {
		if len(chain)+len(der)*2 > maxPEMSize {
			return nil, nil, errors.New("ACME certificate chain is too large")
		}
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificateKey)
	if err != nil {
		return nil, nil, err
	}
	key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return chain, key, nil
}

func validDNSIdentifier(name string) error {
	if len(name) > 253 || strings.TrimSuffix(name, ".") != name || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return errors.New("ACME DNS01 requires a valid DNS name")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("invalid ACME DNS identifier")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return errors.New("invalid ACME DNS identifier")
			}
		}
	}
	return nil
}

func waitTXT(ctx context.Context, name, value string, o Options) error {
	timeout := o.PropagationTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	interval := o.PollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	lookup := o.LookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("wait for DNS01 propagation for %s: %w", name, err)
		}
		records, err := lookup(ctx, name+".")
		if err == nil {
			for _, record := range records {
				if record == value {
					return nil
				}
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("wait for DNS01 propagation for %s: %w", name, ctx.Err())
		case <-timer.C:
		}
	}
}
