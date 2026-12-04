package web

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"
)

func TestCertificateCacheMatchesClientExtensionValidation(t *testing.T) {
	unknown := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	for _, tc := range []struct {
		name  string
		valid bool
		edit  func(*x509.Certificate)
	}{
		{"unknown-purpose-only", false, func(c *x509.Certificate) {
			c.ExtKeyUsage = nil
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{unknown}
		}},
		{"unknown-critical-extension", false, func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: unknown, Critical: true, Value: []byte{5, 0}}}
		}},
		{"server-auth-with-unknown-purpose", true, func(c *x509.Certificate) {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{unknown}
		}},
		{"unknown-noncritical-extension", true, func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: unknown, Value: []byte{5, 0}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, p := testState(t)
			installPair(t, p, validPair(t, 1))
			cache, err := newCertificateCache(p, []string{"edge.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			candidate := makePair(t, 2, []string{"edge.example.com"}, now.Add(-time.Hour), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, tc.edit)
			roots := x509.NewCertPool()
			roots.AddCert(candidate.leaf)
			_, clientErr := candidate.leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "edge.example.com", CurrentTime: now})
			if (clientErr == nil) != tc.valid {
				t.Fatalf("unexpected client validation: %v", clientErr)
			}
			installPair(t, p, candidate)
			got, err := cache.getCertificate(nil)
			wantSerial := int64(1)
			if tc.valid {
				wantSerial = 2
			}
			if err != nil || got == nil || got.Leaf.SerialNumber.Int64() != wantSerial {
				t.Errorf("reload replaced a valid cached pair with material rejected by clients: %v", err)
			}
			if _, err := newCertificateCache(p, []string{"edge.example.com"}); (err == nil) != tc.valid {
				t.Errorf("startup disagrees with client extension requirements: %v", err)
			}
		})
	}
}
