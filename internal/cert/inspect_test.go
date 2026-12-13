package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
	"vpskit/internal/model"
)

func TestVerifyPrivateCAOnInstallAndInspect(t *testing.T) {
	now := time.Now()
	s := testState()
	p := model.PathsAt(t.TempDir())
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	makeRoot := func() (*ecdsa.PrivateKey, *x509.Certificate, string) {
		k := newKey()
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return k, c, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	signer, root, correct := makeRoot()
	leafKey := newKey()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: model.CertDomains(s), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, root, &leafKey.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	chain, key := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	installFixture(t, p, chain, key)
	s.HY2CA = correct
	report, err := Inspect(s, chain, key, false)
	if err != nil || !report.HY2Pinned || len(report.SHA256) != 64 || !report.RenewalDue || report.SystemTrust {
		t.Fatal(err, report)
	}
	if err = Ensure(context.Background(), s, p, Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err = Inspect(s, chain, key, true); err == nil {
		t.Fatal("local CA mistaken for system trust")
	}
	_, _, s.HY2CA = makeRoot()
	if err = Ensure(context.Background(), s, p, Options{}); err == nil {
		t.Fatal("accepted wrong CA")
	}
	if err = Validate(s, p); err == nil {
		t.Fatal("doctor accepted wrong CA")
	}
}

func TestPublicModeDoesNotReusePrivateLeaf(t *testing.T) {
	s := testState()
	p := model.PathsAt(t.TempDir())
	s.CertificateMode = "cloudflare"
	s.Email = ""
	chain, key := testPair(t, certificateNames(s), time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
	installFixture(t, p, chain, key)
	if err := Ensure(context.Background(), s, p, Options{RequireSystemTrust: true}); err == nil {
		t.Fatal("private leaf reused for public mode")
	}
}
