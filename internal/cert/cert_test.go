package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vpskit/internal/model"
)

func testState() *model.State {
	return &model.State{Domain: "example.com", Email: "admin@example.com", CertificateMode: "files", Nodes: map[string]*model.Node{
		"hy2": {Enabled: true}, "ws": {Enabled: true, Host: "www.example.com"},
	}}
}

func testPair(t *testing.T, names []string, before, after time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "fixture"}, DNSNames: names,
		NotBefore: before, NotAfter: after, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func installFixture(t *testing.T, p model.Paths, chain, key []byte) {
	t.Helper()
	if err := activatePair(p, chain, key); err != nil {
		t.Fatal(err)
	}
}

func TestValidateAndExpiry(t *testing.T) {
	s := testState()
	p := model.PathsAt(t.TempDir())
	now := time.Now().Truncate(time.Second)
	chain, key := testPair(t, []string{"example.com", "www.example.com"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	installFixture(t, p, chain, key)
	if err := Validate(s, p); err != nil {
		t.Fatal(err)
	}
	expiry, err := Expiry(p)
	if err != nil || !expiry.Equal(now.Add(60*24*time.Hour)) {
		t.Fatalf("expiry=%v err=%v", expiry, err)
	}
	if err := Ensure(context.Background(), s, p, Options{}); err != nil {
		t.Fatal(err)
	}
	s.CertificateMode = "cloudflare"
	// An existing certificate must be reusable without an email, token or any network.
	s.Email = ""
	if err := Ensure(context.Background(), s, p, Options{HTTPClient: &http.Client{Transport: denyTransport{}}}); err != nil {
		t.Fatal(err)
	}
}

type denyTransport struct{}

func (denyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected network access")
}

func TestValidationFailures(t *testing.T) {
	now := time.Now()
	names := []string{"example.com", "www.example.com"}
	for _, tc := range []struct {
		name          string
		names         []string
		before, after time.Time
		mismatch      bool
	}{
		{"expired", names, now.Add(-48 * time.Hour), now.Add(-time.Hour), false},
		{"not-yet-valid", names, now.Add(time.Hour), now.Add(48 * time.Hour), false},
		{"missing-name", []string{"example.com"}, now.Add(-time.Hour), now.Add(48 * time.Hour), false},
		{"key-mismatch", names, now.Add(-time.Hour), now.Add(48 * time.Hour), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			chain, key := testPair(t, tc.names, tc.before, tc.after)
			if tc.mismatch {
				_, key = testPair(t, names, tc.before, tc.after)
			}
			installFixture(t, p, chain, key)
			if err := Validate(testState(), p); err == nil {
				t.Fatal("accepted invalid certificate")
			}
		})
	}
	t.Run("ed25519", func(t *testing.T) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = validatePEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), names, now, 0)
		if err == nil {
			t.Fatal("accepted unsupported ED25519 certificate")
		}
	})
}

func TestRenewalThresholdAndModes(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	s := testState()
	now := time.Now()
	chain, key := testPair(t, certificateNames(s), now.Add(-time.Hour), now.Add(29*24*time.Hour))
	installFixture(t, p, chain, key)
	if err := Ensure(context.Background(), s, p, Options{}); err != nil {
		t.Fatalf("files mode renews unexpectedly: %v", err)
	}
	s.CertificateMode = "cloudflare"
	if err := Ensure(context.Background(), s, p, Options{}); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("near-expiry cert did not request token: %v", err)
	}
	if err := Validate(s, p); err != nil {
		t.Fatal("renewal failure damaged previous certificate:", err)
	}
	s.CertificateMode = "unknown"
	if err := Ensure(context.Background(), s, p, Options{}); err == nil {
		t.Fatal("accepted unknown mode")
	}
	if err := Ensure(context.Background(), &model.State{}, p, Options{}); err != nil {
		t.Fatal("no-cert state was not skipped:", err)
	}
	if err := Validate(&model.State{}, p); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(context.Background(), nil, p, Options{}); err == nil {
		t.Fatal("accepted nil state")
	}
	if err := Validate(nil, p); err == nil {
		t.Fatal("accepted nil state")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Ensure(ctx, testState(), p, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ignored cancellation: %v", err)
	}
}

func TestTokenFileAndPermissions(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	if err := os.MkdirAll(p.Etc, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(p.Etc, "cloudflare-token")
	const token = "test_only_fake_cloudflare_token_123"
	if err := os.WriteFile(path, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readToken(p, "")
	if err != nil || got != token {
		t.Fatalf("token=%q err=%v", got, err)
	}
	if _, err := readToken(p, token+"\nINJECT"); err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("bad token accepted or echoed: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := readToken(p, ""); err == nil {
			t.Fatal("world-readable secret accepted")
		}
	}
}

func TestAccountKeyReuseAndEndpointIsolation(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	first, err := accountKey(p, "https://acme.example/directory")
	if err != nil {
		t.Fatal(err)
	}
	reused, err := accountKey(p, "https://acme.example/directory")
	if err != nil || !first.Equal(reused) {
		t.Fatalf("account key changed: %v", err)
	}
	different, err := accountKey(p, stagingDirectory)
	if err != nil || first.Equal(different) {
		t.Fatalf("staging shares production account: %v", err)
	}
	files, err := filepath.Glob(filepath.Join(p.Etc, "acme", "*.pem"))
	if err != nil || len(files) != 2 {
		t.Fatalf("files=%v err=%v", files, err)
	}
	if err := os.WriteFile(files[0], []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	// The corrupted account must never be silently replaced.
	if _, err := accountKey(p, "https://acme.example/directory"); err == nil {
		if _, err := accountKey(p, stagingDirectory); err == nil {
			t.Fatal("corrupt account overwritten")
		}
	}
}

func TestActivationRollbackAndCrashRecovery(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	now := time.Now()
	oldCert, oldKey := testPair(t, certificateNames(testState()), now.Add(-time.Hour), now.Add(60*24*time.Hour))
	newCert, newKey := testPair(t, certificateNames(testState()), now.Add(-time.Hour), now.Add(90*24*time.Hour))
	installFixture(t, p, oldCert, oldKey)
	failKey := func(path string, data []byte, mode os.FileMode) error {
		if path == p.Key() {
			return errors.New("simulated key replacement failure")
		}
		return atomicWrite(path, data, mode)
	}
	if err := activatePairWithWrite(p, newCert, newKey, failKey); err == nil {
		t.Fatal("expected activation failure")
	}
	gotCert, _ := os.ReadFile(p.Cert())
	gotKey, _ := os.ReadFile(p.Key())
	if !bytes.Equal(oldCert, gotCert) || !bytes.Equal(oldKey, gotKey) {
		t.Fatal("failed activation did not roll back both files")
	}
	// Simulate a crash after replacing the certificate but before replacing its key.
	journal, err := json.Marshal(pairJournal{Version: 1, CertExists: true, KeyExists: true, Certificate: oldCert, Key: oldKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(journalPath(p), journal, 0600); err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(p.Cert(), newCert, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(p.Cert(), p.Key()); err == nil {
		t.Fatal("fixture did not simulate a torn pair")
	}
	if err := Validate(testState(), p); err != nil {
		t.Fatal("crash recovery failed:", err)
	}
	gotCert, _ = os.ReadFile(p.Cert())
	if !bytes.Equal(oldCert, gotCert) {
		t.Fatal("crash recovery did not restore old certificate")
	}
	if _, err := os.Stat(journalPath(p)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback journal remains: %v", err)
	}
	installFixture(t, p, newCert, newKey)
	if err := Validate(testState(), p); err != nil {
		t.Fatal(err)
	}
}

func TestFirstActivationFailureLeavesNoHalfPair(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	chain, key := testPair(t, certificateNames(testState()), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	err := activatePairWithWrite(p, chain, key, func(path string, data []byte, mode os.FileMode) error {
		if path == p.Key() {
			return errors.New("injected failure")
		}
		return atomicWrite(path, data, mode)
	})
	if err == nil {
		t.Fatal("expected failure")
	}
	for _, path := range []string{p.Cert(), p.Key(), journalPath(p)} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("partial installation remains at %s: %v", path, err)
		}
	}
}

func TestDNSPropagationTimeoutAndCancellation(t *testing.T) {
	options := Options{PropagationTimeout: 10 * time.Millisecond, PollInterval: time.Millisecond, LookupTXT: func(context.Context, string) ([]string, error) { return []string{"unrelated"}, nil }}
	if err := waitTXT(context.Background(), "_acme-challenge.example.com", "wanted", options); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected timeout: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitTXT(ctx, "_acme-challenge.example.com", "wanted", options); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation: %v", err)
	}
}

func TestMissingRequiredNameCannotBeMaskedByAnotherNode(t *testing.T) {
	for _, missing := range []string{"domain", "ws-host"} {
		t.Run(missing, func(t *testing.T) {
			s := testState()
			p := model.PathsAt(t.TempDir())
			chain, key := testPair(t, certificateNames(s), time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
			installFixture(t, p, chain, key)
			if missing == "domain" {
				s.Domain = ""
			} else {
				s.Nodes["ws"].Host = ""
			}
			if err := Validate(s, p); err == nil {
				t.Fatal("accepted enabled node with missing certificate name")
			}
			if err := Ensure(context.Background(), s, p, Options{}); err == nil {
				t.Fatal("reused certificate despite a missing required name")
			}
		})
	}
}

func TestInvalidRollbackJournalDoesNotChangeTLSFiles(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	chain, key := testPair(t, certificateNames(testState()), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	installFixture(t, p, chain, key)
	if err := atomicWrite(journalPath(p), []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Validate(testState(), p); err == nil {
		t.Fatal("ignored corrupt rollback journal")
	}
	gotCert, _ := os.ReadFile(p.Cert())
	gotKey, _ := os.ReadFile(p.Key())
	if !bytes.Equal(chain, gotCert) || !bytes.Equal(key, gotKey) {
		t.Fatal("corrupt journal changed TLS files")
	}
}

func TestBoundedRegularFileReads(t *testing.T) {
	dir := t.TempDir()
	if _, err := readRegular(dir, 100); err == nil {
		t.Fatal("accepted a directory as a secret file")
	}
	path := filepath.Join(dir, "oversize")
	if err := os.WriteFile(path, []byte("too large"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegular(path, 2); err == nil {
		t.Fatal("accepted an oversized file")
	}
	if err := atomicWrite(dir, []byte("invalid"), 0600); err == nil {
		t.Fatal("replaced a directory")
	}
}
