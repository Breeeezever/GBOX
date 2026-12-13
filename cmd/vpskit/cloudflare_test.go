package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpskit/internal/cert"
	"vpskit/internal/model"
)

func TestCloudflareLoginReusesAndReplacesOnlyAfterSuccessfulCheck(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	const oldToken = "fake_old_cloudflare_token_not_for_production"
	const newToken = "fake_new_cloudflare_token_not_for_production"
	accepted := oldToken
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("login changed remote state")
		}
		if r.Header.Get("Authorization") != "Bearer "+accepted {
			w.WriteHeader(403)
			w.Write([]byte(newToken))
			return
		}
		var result any = []any{}
		if r.URL.Path == "/zones" && r.URL.Query().Get("name") == "example.com" {
			result = []any{map[string]string{"id": "zone-1", "name": "example.com"}}
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
	}))
	defer server.Close()
	o := cert.Options{CloudflareAPI: server.URL}
	domains := []string{"mail.example.com"}
	if err := cert.SaveCloudflareToken(p, oldToken); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	prompts := 0
	prompt := func() (string, error) { prompts++; return newToken, nil }
	if err := loginCloudflare(context.Background(), p, domains, "", false, o, prompt, &out); err != nil || prompts != 0 {
		t.Fatalf("did not reuse valid authorization: %v", err)
	}
	if err := loginCloudflare(context.Background(), p, domains, "", true, o, prompt, &out); err == nil {
		t.Fatal("invalid replacement was accepted")
	}
	if got, _ := cert.LoadCloudflareToken(p); got != oldToken {
		t.Fatal("failed check overwrote prior credential")
	}
	accepted = newToken
	if err := loginCloudflare(context.Background(), p, domains, "", false, o, prompt, &out); err != nil {
		t.Fatal(err)
	}
	if got, _ := cert.LoadCloudflareToken(p); got != newToken {
		t.Fatal("failed saved authorization was not repaired")
	}
	if strings.Contains(out.String(), oldToken) || strings.Contains(out.String(), newToken) {
		t.Fatal("credential leaked in progress output")
	}
	if prompts != 2 {
		t.Fatalf("unexpected prompts: %d", prompts)
	}
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(newToken), 0600); err != nil {
		t.Fatal(err)
	}
	if err := loginCloudflare(context.Background(), p, domains, file, true, o, nil, &out); err != nil {
		t.Fatal("noninteractive private-file login failed:", err)
	}
	canceled := errors.New("operator canceled")
	if err := loginCloudflare(context.Background(), p, domains, "", true, o, func() (string, error) { return "", canceled }, &out); !errors.Is(err, canceled) {
		t.Fatal("cancellation lost")
	}
}

func TestCloudflareDomainsUsesCertificateNamesWithoutRequiringEmail(t *testing.T) {
	oldPaths := paths
	defer func() { paths = oldPaths }()
	paths = model.PathsAt(t.TempDir())
	s, _ := model.New()
	s.Domain, s.Nodes["ws"].Host, s.Email = "mail.example.com", "ws.example.com", ""
	if err := os.MkdirAll(paths.Etc, 0700); err != nil {
		t.Fatal(err)
	}
	data, _ := model.Encode(s)
	if err := os.WriteFile(paths.State(), data, 0600); err != nil {
		t.Fatal(err)
	}
	names, err := cloudflareDomains("", "")
	if err != nil || len(names) != 2 {
		t.Fatalf("first login incorrectly depends on email: %v %v", names, err)
	}
	if _, err := cloudflareDomains(paths.State(), "example.com"); err == nil {
		t.Fatal("accepted ambiguous domain selection")
	}
}
