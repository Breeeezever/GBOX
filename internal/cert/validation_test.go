package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"vpskit/internal/model"
)

// Trust the fixture explicitly so failures come from its declared TLS purpose
// or critical extensions, rather than the absence of a public issuing CA.
func TestValidationMatchesClientExtensionRequirements(t *testing.T) {
	unknownOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	for _, tc := range []struct {
		name          string
		usages        []x509.ExtKeyUsage
		unknownUsages []asn1.ObjectIdentifier
		extensions    []pkix.Extension
		wantValid     bool
	}{
		{name: "unknown-purpose-only", unknownUsages: []asn1.ObjectIdentifier{unknownOID}},
		{name: "unhandled-critical-extension", usages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, extensions: []pkix.Extension{{Id: unknownOID, Critical: true, Value: []byte{5, 0}}}},
		{name: "server-auth-and-unknown-purpose", usages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, unknownUsages: []asn1.ObjectIdentifier{unknownOID}, wantValid: true},
		{name: "unknown-noncritical-extension", usages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, extensions: []pkix.Extension{{Id: unknownOID, Value: []byte{5, 0}}}, wantValid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testState()
			p := model.PathsAt(t.TempDir())
			now := time.Now()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1), DNSNames: certificateNames(s),
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
				KeyUsage:    x509.KeyUsageDigitalSignature,
				ExtKeyUsage: tc.usages, UnknownExtKeyUsage: tc.unknownUsages,
				ExtraExtensions: tc.extensions,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			_, clientErr := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: s.Domain, CurrentTime: now})
			if (clientErr == nil) != tc.wantValid {
				t.Fatalf("client validation: %v, want valid=%v", clientErr, tc.wantValid)
			}
			keyDER, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
			installFixture(t, p, chain, keyPEM)
			if err := Validate(s, p); (err == nil) != tc.wantValid {
				t.Fatalf("Validate: %v, want valid=%v", err, tc.wantValid)
			}
			if err := Ensure(context.Background(), s, p, Options{}); (err == nil) != tc.wantValid {
				t.Fatalf("files mode: %v, want valid=%v", err, tc.wantValid)
			}
		})
	}
}
