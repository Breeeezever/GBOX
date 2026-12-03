package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vpskit/internal/model"
)

// This loopback-only server exercises the real x/crypto/acme protocol client.
// Cloudflare records are independent objects, including a foreign TXT with the
// same name. Cleanup can succeed only by addressing our returned record IDs.
type fakeCA struct {
	t               *testing.T
	server          *httptest.Server
	mu              sync.Mutex
	signer          *ecdsa.PrivateKey
	accounts        map[string]bool
	accountRequests int
	orders          []*fakeOrder
	records         map[string]fakeTXT
	nextRecord      int
	deleted         []string
	nonce           int
	lifetime        time.Duration
	failChallenge   bool
	failFinalize    bool
	failCleanup     bool
	badCertificate  bool
	hideDNS         bool
	canceled        bool
}
type fakeTXT struct{ Name, Content string }
type fakeOrder struct {
	Names       []string
	Valid       []bool
	Certificate []byte
}

func newFakeCA(t *testing.T) *fakeCA {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeCA{t: t, signer: signer, accounts: make(map[string]bool), records: map[string]fakeTXT{
		"foreign-record": {Name: "_acme-challenge.example.com", Content: "keep-existing-TXT"},
	}, lifetime: 90 * 24 * time.Hour}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeCA) options() Options {
	return Options{Token: "fake_test_token_never_use_in_production", DirectoryURL: f.server.URL + "/acme/directory", CloudflareAPI: f.server.URL + "/cf", HTTPClient: f.server.Client(),
		LookupTXT: f.lookup, PollInterval: time.Millisecond, PropagationTimeout: 200 * time.Millisecond}
}

func (f *fakeCA) lookup(ctx context.Context, name string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hideDNS {
		return nil, nil
	}
	var result []string
	for _, record := range f.records {
		if record.Name == strings.TrimSuffix(name, ".") {
			result = append(result, record.Content)
		}
	}
	return result, nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (f *fakeCA) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nonce++
	w.Header().Set("Replay-Nonce", fmt.Sprintf("test_nonce_%d", f.nonce))
	path := r.URL.Path
	if strings.HasPrefix(path, "/cf/") {
		f.serveCloudflare(w, r)
		return
	}
	base := f.server.URL
	switch path {
	case "/acme/directory":
		writeJSON(w, 200, map[string]any{"newNonce": base + "/acme/nonce", "newAccount": base + "/acme/account", "newOrder": base + "/acme/new-order"})
		return
	case "/acme/nonce":
		w.WriteHeader(204)
		return
	}
	var outer struct{ Protected, Payload, Signature string }
	if err := json.NewDecoder(r.Body).Decode(&outer); err != nil {
		f.t.Errorf("invalid JWS: %v", err)
		http.Error(w, "bad JWS", 400)
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(outer.Payload)
	if err != nil {
		f.t.Error(err)
		http.Error(w, "bad payload", 400)
		return
	}
	protected, err := base64.RawURLEncoding.DecodeString(outer.Protected)
	if err != nil {
		f.t.Error(err)
		http.Error(w, "bad protected header", 400)
		return
	}
	var headers map[string]json.RawMessage
	if err := json.Unmarshal(protected, &headers); err != nil {
		f.t.Error(err)
		http.Error(w, "bad headers", 400)
		return
	}
	switch path {
	case "/acme/account":
		f.accountRequests++
		jwk := string(headers["jwk"])
		if jwk == "" {
			f.t.Error("registration omitted account JWK")
		}
		status := http.StatusCreated
		if f.accounts[jwk] {
			status = http.StatusOK
		}
		f.accounts[jwk] = true
		w.Header().Set("Location", base+"/acme/account/1")
		writeJSON(w, status, map[string]any{"status": "valid", "contact": []string{"mailto:admin@example.com"}, "orders": base + "/acme/orders"})
		return
	case "/acme/new-order":
		if len(headers["kid"]) == 0 {
			f.t.Error("order omitted account KID")
		}
		var request struct {
			Identifiers []struct{ Type, Value string }
		}
		if err := json.Unmarshal(payload, &request); err != nil {
			f.t.Error(err)
			http.Error(w, "bad order", 400)
			return
		}
		order := &fakeOrder{}
		for _, id := range request.Identifiers {
			order.Names = append(order.Names, id.Value)
			order.Valid = append(order.Valid, false)
		}
		f.orders = append(f.orders, order)
		index := len(f.orders) - 1
		w.Header().Set("Location", fmt.Sprintf("%s/acme/order/%d", base, index))
		writeJSON(w, 201, f.orderJSON(index))
		return
	}
	pieces := strings.Split(strings.TrimPrefix(path, "/acme/"), "/")
	if len(pieces) < 2 {
		http.NotFound(w, r)
		return
	}
	index, err := strconv.Atoi(pieces[1])
	if err != nil || index < 0 || index >= len(f.orders) {
		http.NotFound(w, r)
		return
	}
	order := f.orders[index]
	switch pieces[0] {
	case "order":
		writeJSON(w, 200, f.orderJSON(index))
	case "auth", "challenge":
		if len(pieces) != 3 {
			http.NotFound(w, r)
			return
		}
		authIndex, err := strconv.Atoi(pieces[2])
		if err != nil || authIndex < 0 || authIndex >= len(order.Names) {
			http.NotFound(w, r)
			return
		}
		status := "pending"
		challengeURL := fmt.Sprintf("%s/acme/challenge/%d/%d", base, index, authIndex)
		challenge := map[string]any{"type": "dns-01", "url": challengeURL, "token": fmt.Sprintf("challenge_%d_%d", index, authIndex), "status": "pending"}
		if pieces[0] == "challenge" {
			if f.failChallenge {
				writeJSON(w, 400, map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "test validation rejected"})
				return
			}
			// Acknowledgment must happen after the expected TXT has appeared.
			found := false
			for id, record := range f.records {
				if id != "foreign-record" && record.Name == "_acme-challenge."+order.Names[authIndex] {
					found = true
				}
			}
			if !found {
				f.t.Error("challenge accepted before TXT creation")
			}
			order.Valid[authIndex] = true
			challenge["status"] = "valid"
			writeJSON(w, 200, challenge)
			return
		}
		if order.Valid[authIndex] {
			status = "valid"
			challenge["status"] = "valid"
		}
		writeJSON(w, 200, map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": order.Names[authIndex]}, "challenges": []any{challenge}})
	case "finalize":
		if f.failFinalize {
			writeJSON(w, 400, map[string]any{"type": "urn:ietf:params:acme:error:badCSR", "detail": "test rejected CSR"})
			return
		}
		var request struct{ CSR string }
		if err := json.Unmarshal(payload, &request); err != nil {
			f.t.Error(err)
			http.Error(w, "bad finalize", 400)
			return
		}
		csrDER, err := base64.RawURLEncoding.DecodeString(request.CSR)
		if err != nil {
			f.t.Error(err)
			http.Error(w, "bad CSR", 400)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			f.t.Error(err)
			http.Error(w, "bad CSR", 400)
			return
		}
		if err := csr.CheckSignature(); err != nil {
			f.t.Error(err)
			http.Error(w, "bad signature", 400)
			return
		}
		names := csr.DNSNames
		if f.badCertificate {
			names = []string{"wrong.example.net"}
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(index + 1)), DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(f.lifetime), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, template, template, csr.PublicKey, f.signer)
		if err != nil {
			f.t.Error(err)
			http.Error(w, "signing failed", 500)
			return
		}
		order.Certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		// Deliberately omit Location: CreateCertFromOrder uses the original order URI.
		writeJSON(w, 200, f.orderJSON(index))
	case "cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(order.Certificate)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeCA) orderJSON(index int) map[string]any {
	order := f.orders[index]
	base := f.server.URL
	status := "ready"
	var auth []string
	for i, valid := range order.Valid {
		if !valid {
			status = "pending"
		}
		auth = append(auth, fmt.Sprintf("%s/acme/auth/%d/%d", base, index, i))
	}
	if len(order.Certificate) > 0 {
		status = "valid"
	}
	return map[string]any{"status": status, "authorizations": auth, "finalize": fmt.Sprintf("%s/acme/finalize/%d", base, index), "certificate": fmt.Sprintf("%s/acme/cert/%d", base, index)}
}

func (f *fakeCA) serveCloudflare(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer fake_test_token_never_use_in_production" {
		f.t.Error("missing fake bearer token")
		http.Error(w, "unauthorized", 401)
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/cf/zones":
		result := []map[string]string{}
		if r.URL.Query().Get("name") == "example.com" {
			result = append(result, map[string]string{"id": "test-zone", "name": "example.com"})
		}
		writeJSON(w, 200, map[string]any{"success": true, "result": result})
	case r.Method == "POST" && r.URL.Path == "/cf/zones/test-zone/dns_records":
		var record struct {
			Type, Name, Content string
			TTL                 int
		}
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
			f.t.Error(err)
			http.Error(w, "bad record", 400)
			return
		}
		if record.Type != "TXT" || record.TTL != 120 {
			f.t.Error("unexpected record type/TTL")
		}
		f.nextRecord++
		id := fmt.Sprintf("created-record-%d", f.nextRecord)
		f.records[id] = fakeTXT{Name: record.Name, Content: record.Content}
		writeJSON(w, 200, map[string]any{"success": true, "result": map[string]string{"id": id}})
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/cf/zones/test-zone/dns_records/"):
		id := strings.TrimPrefix(r.URL.Path, "/cf/zones/test-zone/dns_records/")
		if id == "foreign-record" {
			f.t.Error("deleted unrelated TXT")
		}
		if r.Context().Err() != nil {
			f.canceled = true
		}
		f.deleted = append(f.deleted, id)
		if f.failCleanup {
			writeJSON(w, 403, map[string]any{"success": false})
			return
		}
		delete(f.records, id)
		writeJSON(w, 200, map[string]any{"success": true, "result": map[string]string{"id": id}})
	default:
		f.t.Errorf("unexpected Cloudflare operation %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func TestEnsureACMEDNS01AccountReuseAndCertificateReuse(t *testing.T) {
	f := newFakeCA(t)
	p := model.PathsAt(t.TempDir())
	s := testState()
	s.CertificateMode = "cloudflare"
	// First issuance intentionally has a short validity so a second Ensure renews.
	f.lifetime = 7 * 24 * time.Hour
	options := f.options()
	if err := os.MkdirAll(p.Etc, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Etc, "cloudflare-token"), []byte(options.Token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	options.Token = ""
	if err := Ensure(context.Background(), s, p, options); err != nil {
		t.Fatal(err)
	}
	if err := Validate(s, p); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.lifetime = 90 * 24 * time.Hour
	f.mu.Unlock()
	if err := Ensure(context.Background(), s, p, f.options()); err != nil {
		t.Fatal("account reuse/renewal:", err)
	}
	before, err := os.ReadFile(p.Cert())
	if err != nil {
		t.Fatal(err)
	}
	if err := Ensure(context.Background(), s, p, f.options()); err != nil {
		t.Fatal("certificate reuse:", err)
	}
	after, _ := os.ReadFile(p.Cert())
	if string(before) != string(after) {
		t.Fatal("valid certificate was unnecessarily replaced")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.accounts) != 1 || f.accountRequests != 2 || len(f.orders) != 2 {
		t.Fatalf("accounts=%d registration requests=%d orders=%d", len(f.accounts), f.accountRequests, len(f.orders))
	}
	if len(f.deleted) != 4 || len(f.records) != 1 || f.records["foreign-record"].Content != "keep-existing-TXT" {
		t.Fatalf("incorrect TXT cleanup: deleted=%v remaining=%v", f.deleted, f.records)
	}
	files, err := filepath.Glob(filepath.Join(p.Etc, "acme", "*.pem"))
	if err != nil || len(files) != 1 {
		t.Fatalf("persisted accounts=%v err=%v", files, err)
	}
}

func TestEnsureACMEFailureCleansOwnTXTAndPreservesPair(t *testing.T) {
	for _, failure := range []string{"challenge", "finalize", "propagation", "bad-certificate", "cancel"} {
		t.Run(failure, func(t *testing.T) {
			f := newFakeCA(t)
			p := model.PathsAt(t.TempDir())
			s := testState()
			s.CertificateMode = "cloudflare"
			oldCert, oldKey := testPair(t, certificateNames(s), time.Now().Add(-time.Hour), time.Now().Add(7*24*time.Hour))
			installFixture(t, p, oldCert, oldKey)
			options := f.options()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch failure {
			case "challenge":
				f.failChallenge = true
			case "finalize":
				f.failFinalize = true
			case "propagation":
				f.hideDNS = true
			case "bad-certificate":
				f.badCertificate = true
			case "cancel":
				options.LookupTXT = func(context.Context, string) ([]string, error) { cancel(); return nil, context.Canceled }
			}
			err := Ensure(ctx, s, p, options)
			if err == nil {
				t.Fatal("expected issuance failure")
			}
			if failure == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation: %v", err)
			}
			cert, _ := os.ReadFile(p.Cert())
			key, _ := os.ReadFile(p.Key())
			if string(cert) != string(oldCert) || string(key) != string(oldKey) {
				t.Fatal("issuance failure changed prior pair")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.records) != 1 || f.records["foreign-record"].Content != "keep-existing-TXT" || len(f.deleted) == 0 || f.canceled {
				t.Fatalf("cleanup failed: records=%v deleted=%v canceled=%v", f.records, f.deleted, f.canceled)
			}
		})
	}
}

func TestCloudflareRejectsRedirectsAndRedactsServerErrors(t *testing.T) {
	const secret = "fake_test_token_never_use_in_production"
	var redirected bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected = true; w.WriteHeader(200) }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, target.URL, 302)
			return
		}
		w.WriteHeader(403)
		_, _ = io.WriteString(w, "Bearer "+secret)
	}))
	defer server.Close()
	cf, err := newCloudflare(server.URL, secret, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/redirect", "/error"} {
		err := cf.call(context.Background(), http.MethodGet, path, nil, nil)
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("unsafe API error: %v", err)
		}
	}
	if redirected {
		t.Fatal("API token followed redirect")
	}
	if _, err := newCloudflare("http://example.com/cf", secret, server.Client()); err == nil {
		t.Fatal("accepted cleartext public token endpoint")
	}
}

// A certificate can have been issued successfully even when deleting the owned
// challenge records fails. That failure must prevent any TLS-pair activation.
func TestEnsureIssuedCertificateCleanupFailurePreservesOldPair(t *testing.T) {
	f := newFakeCA(t)
	f.failCleanup = true
	p := model.PathsAt(t.TempDir())
	s := testState()
	s.CertificateMode = "cloudflare"
	oldCert, oldKey := testPair(t, certificateNames(s), time.Now().Add(-time.Hour), time.Now().Add(7*24*time.Hour))
	installFixture(t, p, oldCert, oldKey)
	err := Ensure(context.Background(), s, p, f.options())
	if err == nil || !strings.Contains(err.Error(), "cleanup DNS challenge") {
		t.Fatalf("expected cleanup failure, got %v", err)
	}
	gotCert, _ := os.ReadFile(p.Cert())
	gotKey, _ := os.ReadFile(p.Key())
	if string(gotCert) != string(oldCert) || string(gotKey) != string(oldKey) {
		t.Fatal("cleanup failure activated newly issued certificate")
	}
	if err := Validate(s, p); err != nil {
		t.Fatal("old TLS pair no longer usable:", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.orders) != 1 || len(f.orders[0].Certificate) == 0 {
		t.Fatal("test did not reach certificate issuance/download")
	}
	if len(f.deleted) != 2 || len(f.records) != 3 || f.records["foreign-record"].Content != "keep-existing-TXT" {
		t.Fatalf("cleanup attempts/records: deleted=%v records=%v", f.deleted, f.records)
	}
}
