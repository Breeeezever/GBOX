package cert

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vpskit/internal/model"
)

func TestCloudflareLoginCheckIsReadOnlyAndUsesExactClosestZone(t *testing.T) {
	const token = "fake_cloudflare_login_token_not_for_production"
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.String())
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("login wrote DNS or sent incorrect authorization")
		}
		var result any = []any{}
		switch r.URL.Path {
		case "/zones":
			name := r.URL.Query().Get("name")
			if name == "sub.example.com" {
				result = []any{map[string]string{"id": "closest-zone", "name": name}}
			} else {
				// A suffix-confusing response must not be accepted as the zone.
				result = []any{map[string]string{"id": "wrong-zone", "name": "example.com.attacker.test"}}
			}
		case "/zones/closest-zone/dns_records":
			if r.URL.Query().Get("type") != "TXT" || r.URL.Query().Get("per_page") != "1" || r.URL.Query().Get("name") != "_acme-challenge.mail.sub.example.com" {
				t.Error("queried unrelated records")
			}
		default:
			t.Error("unexpected user profile or unrelated zone request")
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
	}))
	defer server.Close()
	zones, err := CheckCloudflare(context.Background(), []string{"MAIL.SUB.EXAMPLE.COM.", "mail.sub.example.com"}, Options{Token: token, CloudflareAPI: server.URL})
	if err != nil || len(zones) != 1 || zones[0].Name != "sub.example.com" || zones[0].ID != "closest-zone" || len(requests) != 3 {
		t.Fatalf("incorrect zone discovery: %v %v; %d requests", zones, err, len(requests))
	}
}

func TestCloudflareLoginRejectsBadScopeNamesAndRedactsErrors(t *testing.T) {
	const token = "fake_cloudflare_login_token_not_for_production"
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path == "/zones" {
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{map[string]string{"id": "zone-1", "name": r.URL.Query().Get("name")}}})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(token)) // hostile/untrusted server echo must not reach logs
	}))
	defer server.Close()
	o := Options{Token: token, CloudflareAPI: server.URL}
	for _, names := range [][]string{nil, {"107.150.7.134"}, {"https://example.com"}, {"example.com", "bad/name"}} {
		if _, err := CheckCloudflare(context.Background(), names, o); err == nil {
			t.Fatal("accepted invalid domain")
		}
	}
	if calls != 0 {
		t.Fatal("invalid input sent credentials to network")
	}
	_, err := CheckCloudflare(context.Background(), []string{"mail.example.com"}, o)
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "DNS Edit") {
		t.Fatalf("unexpected scope error: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CheckCloudflare(ctx, []string{"mail.example.com"}, o); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
}

func TestCloudflareCredentialLifecycleAndPrivateFiles(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	const token = "fake_cloudflare_saved_token_not_for_production"
	if err := SaveCloudflareToken(p, token); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCloudflareToken(p)
	if err != nil || got != token {
		t.Fatal("saved token cannot be reused")
	}
	if err := SaveCloudflareToken(p, "bad\n"+token); err == nil {
		t.Fatal("accepted malformed replacement")
	}
	if got, _ := LoadCloudflareToken(p); got != token {
		t.Fatal("bad replacement destroyed saved token")
	}
	path := filepath.Join(p.Etc, "cloudflare-token")
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
			t.Fatal("saved credential is not owner-only")
		}
		os.Chmod(path, 0644)
		if _, err := LoadCloudflareToken(p); err == nil {
			t.Fatal("accepted public credential file")
		}
		os.Chmod(path, 0600)
	}
	if err := ForgetCloudflareToken(p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCloudflareToken(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("logout did not remove credential")
	}
	if err := ForgetCloudflareToken(p); err != nil {
		t.Fatal("logout is not idempotent")
	}
	if err := os.Symlink(filepath.Join(p.Etc, "unrelated"), path); err != nil {
		t.Skip("symlink unavailable on this host")
	}
	if _, err := LoadCloudflareToken(p); err == nil {
		t.Fatal("accepted symlink credential")
	}
	if err := SaveCloudflareToken(p, token); err == nil {
		t.Fatal("replaced symlink credential")
	}
	if err := ForgetCloudflareToken(p); err == nil {
		t.Fatal("removed symlink credential")
	}
}
