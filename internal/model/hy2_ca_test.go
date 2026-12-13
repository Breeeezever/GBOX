package model_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
	"vpskit/internal/model"
)

func TestParseHY2CA(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	makeCA := func(isCA bool, from, to time.Time) string {
		v := &x509.Certificate{SerialNumber: big.NewInt(123), Subject: pkix.Name{CommonName: "CA test"}, NotBefore: from, NotAfter: to, IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, v, v, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	good := makeCA(true, now.Add(-time.Hour), now.Add(time.Hour))
	if _, err := model.ParseHY2CA(good); err != nil {
		t.Fatal(err)
	}
	t.Run("certificate-mode-migration", func(t *testing.T) {
		s, err := model.New()
		if err != nil {
			t.Fatal(err)
		}
		s.Server, s.Domain, s.Nodes["ws"].Host = "203.0.113.20", "origin.example.com", "ws.example.com"
		s.CertificateMode, s.HY2CA = "files", good
		if err := model.Validate(s); err != nil {
			t.Fatal("private CA files mode:", err)
		}
		s.CertificateMode = "cloudflare"
		if err := model.Validate(s); err == nil || !strings.Contains(err.Error(), "clear hy2_ca") {
			t.Fatal("public issuance retained private client trust:", err)
		}
		s.HY2CA = ""
		if err := model.Validate(s); err != nil {
			t.Fatal("public CA migration:", err)
		}
	})
	for name, value := range map[string]string{"empty": "", "secret": "PRIVATE SECRET MATERIAL", "garbage": "prefix" + good, "oversized": strings.Repeat("x", 65537), "multiple": good + good, "leaf": makeCA(false, now.Add(-time.Hour), now.Add(time.Hour)), "expired": makeCA(true, now.Add(-2*time.Hour), now.Add(-time.Hour)), "future": makeCA(true, now.Add(time.Hour), now.Add(2*time.Hour))} {
		t.Run(name, func(t *testing.T) {
			if _, err := model.ParseHY2CA(value); err == nil {
				t.Fatal("accepted invalid CA")
			} else if strings.Contains(err.Error(), "SECRET") {
				t.Fatal("error disclosed input")
			}
		})
	}
}
