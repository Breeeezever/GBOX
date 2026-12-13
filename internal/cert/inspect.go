package cert

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
	"vpskit/internal/model"
)

// Report deliberately contains no PEM, account data, node secrets or key bytes.
type Report struct {
	Names       []string  `json:"required_names"`
	Issuer      string    `json:"issuer"`
	Expires     time.Time `json:"expires"`
	SHA256      string    `json:"leaf_sha256"`
	RenewalDue  bool      `json:"renewal_due"`
	HY2Pinned   bool      `json:"hy2_ca_verified"`
	SystemTrust bool      `json:"system_trust_verified"`
}

func Inspect(s *model.State, chain, key []byte, system bool) (*Report, error) {
	if s == nil || !model.NeedsCert(s) {
		return nil, errors.New("未启用需要本地证书的服务")
	}
	names, err := requiredNames(s)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	pair, err := ValidatePair(chain, key, names, now)
	if err != nil {
		return nil, err
	}
	leaf := pair.Leaf
	report := &Report{Names: names, Issuer: leaf.Issuer.String(), Expires: leaf.NotAfter.UTC(), SHA256: fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)), RenewalDue: !leaf.NotAfter.After(now.Add(30 * 24 * time.Hour))}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New("无法解析中间证书")
		}
		intermediates.AddCert(c)
	}
	verify := func(roots *x509.CertPool, domain string) error {
		_, err := leaf.Verify(x509.VerifyOptions{DNSName: domain, Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err
	}
	if h := s.Nodes["hy2"]; h != nil && h.Enabled && s.HY2CA != "" {
		ca, err := model.ParseHY2CA(s.HY2CA)
		if err != nil {
			return nil, err
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		if err = verify(roots, s.Domain); err != nil {
			return nil, fmt.Errorf("HY2 私有 CA 无法验证服务端证书链: %w", err)
		}
		report.HY2Pinned = true
	}
	if system {
		for _, name := range names {
			if err := verify(nil, name); err != nil {
				return nil, fmt.Errorf("系统 CA 无法验证 %s: %w", name, err)
			}
		}
		report.SystemTrust = true
	}
	return report, nil
}

// LeafExpiry is deliberately read-only, even for expired certificates or a
// pending pair rollback. It describes the leaf, not proof of a working pair.
func LeafExpiry(chainPath string) (time.Time, error) {
	data, err := readRegular(chainPath, maxPEMSize)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, errors.New("missing certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return leaf.NotAfter.UTC(), nil
}
func InspectFiles(s *model.State, chainPath, keyPath string, system bool) (*Report, error) {
	chain, err := readRegular(chainPath, maxPEMSize)
	if err != nil {
		return nil, err
	}
	key, err := readRegular(keyPath, maxPEMSize)
	if err != nil {
		return nil, err
	}
	return Inspect(s, chain, key, system)
}
