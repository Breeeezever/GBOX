package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/platform"
	"vpskit/internal/store"
)

func nodeFixture(t *testing.T) *model.State {
	t.Helper()
	s, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server, s.Domain, s.Nodes["ws"].Host = "192.0.2.10", "origin.example.com", "ws.example.com"
	if err = model.Validate(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNodeTogglePreservesCredentialsAndRebuildsDependencies(t *testing.T) {
	base := nodeFixture(t)
	base.Nodes["hy2"].Hop = "20000-20010"
	for _, kind := range model.Kinds {
		t.Run(kind, func(t *testing.T) {
			before := model.Clone(base)
			o, err := parseNode([]string{kind, "--enabled=false"})
			if err != nil {
				t.Fatal(err)
			}
			disabled, err := o.candidate(base)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(base, before) {
				t.Fatal("mutated source")
			}
			want := model.Clone(base)
			want.Nodes[kind].Enabled = false
			if !reflect.DeepEqual(disabled, want) {
				t.Fatal("toggle changed credentials or another node")
			}
			rendered, err := core.Render(disabled, model.PathsAt(t.TempDir()))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(rendered, []byte(`"tag": "`+kind+`"`)) {
				t.Fatal("disabled inbound was retained")
			}
			exports, err := client.Render(disabled)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(exports["sing-box.json"], []byte(base.Nodes[kind].Name)) {
				t.Fatal("disabled node was exported")
			}
			if kind == "hy2" {
				rules, err := platform.HopRules(disabled)
				if err != nil || strings.Contains(rules, "20000") {
					t.Fatalf("disabled HY2 retained hopping: %s %v", rules, err)
				}
			}
			o, _ = parseNode([]string{kind, "--enabled=true"})
			restored, err := o.candidate(disabled)
			if err != nil || !reflect.DeepEqual(restored, base) {
				t.Fatal("re-enable lost original credentials/settings", err)
			}
		})
	}
}

func TestNodePortChangeUpdatesServerClientAndHopping(t *testing.T) {
	s := nodeFixture(t)
	o, err := parseNode([]string{"hy2", "--port", "34443", "--hop", "21000-21010", "--hop-seconds", "45"})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := o.candidate(s)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := platform.HopRules(candidate)
	if err != nil || !strings.Contains(rules, "34443") || !strings.Contains(rules, "21000-21010") {
		t.Fatalf("hop not updated: %s %v", rules, err)
	}
	server, err := core.Render(candidate, model.PathsAt(t.TempDir()))
	if err != nil || !bytes.Contains(server, []byte(`"listen_port": 34443`)) {
		t.Fatal("server port not updated", err)
	}
	exports, err := client.Render(candidate)
	if err != nil || !bytes.Contains(exports["sing-box.json"], []byte(`"21000:21010"`)) || !bytes.Contains(exports["sing-box.json"], []byte(`"hop_interval": "45s"`)) {
		t.Fatal("client hopping range/interval not updated", err)
	}
	o, _ = parseNode([]string{"hy2", "--hop="})
	single, err := o.candidate(candidate)
	if err != nil {
		t.Fatal(err)
	}
	exports, err = client.Render(single)
	if err != nil || !bytes.Contains(exports["sing-box.json"], []byte(`"server_port": 34443`)) {
		t.Fatal("single-port export lost updated base port", err)
	}
}

func TestNodeRejectsInvalidChangesBeforeWriting(t *testing.T) {
	s := nodeFixture(t)
	for _, args := range [][]string{
		{"hy2", "--fingerprint", "chrome"}, {"ws", "--hop", "20000-20010"}, {"missing", "--enabled"},
		{"reality"}, {"reality", "extra", "--enabled"}, {"reality", "--port", "443", "--config", "a.json"},
		{"reality", "--port", "443", "--out", "a.json"}, {"reality", "--enabled", "--chain-file", "a.pem"},
		{"reality", "--enabled", "--dry-run", "--token-file", "secret"}, {"reality", "--enabled", "--config="},
	} {
		if _, err := parseNode(args); err == nil {
			t.Fatalf("accepted invalid CLI: %v", args)
		}
	}
	for _, args := range [][]string{
		{"reality", "--port", "0"}, {"reality", "--port", "9443"}, {"reality", "--name", "direct"},
		{"reality", "--fingerprint", "invalid"}, {"hy2", "--hop", "20000-10000"},
		{"hy2", "--hop-seconds", "0"}, {"reality", "--enabled=false", "--port", "4443"},
	} {
		o, err := parseNode(args)
		if err != nil {
			t.Fatal(err)
		}
		before := model.Clone(s)
		if _, err = o.candidate(s); err == nil {
			t.Fatalf("accepted invalid state: %v", args)
		}
		if !reflect.DeepEqual(s, before) {
			t.Fatal("failed candidate mutated state")
		}
	}
	for _, k := range []string{"anytls", "ws", "hy2"} {
		s.Nodes[k].Enabled = false
	}
	o, _ := parseNode([]string{"reality", "--enabled=false"})
	if _, err := o.candidate(s); err == nil {
		t.Fatal("disabled last node")
	}
}

func TestNodeOfflinePreviewAndExclusiveOutput(t *testing.T) {
	s := nodeFixture(t)
	body, _ := model.Encode(s)
	source := filepath.Join(t.TempDir(), "source.json")
	if err := store.Atomic(source, body, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"node", "reality", "--port", "4443", "--config", source}
	if err := run(context.Background(), append(args, "--dry-run")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(source); !bytes.Equal(b, body) {
		t.Fatal("preview rewrote input")
	}
	dest := filepath.Join(t.TempDir(), "candidate.json")
	if err := run(context.Background(), append(args, "--out", dest)); err != nil {
		t.Fatal(err)
	}
	candidate, err := model.Load(dest)
	if err != nil || candidate.Nodes["reality"].Port != 4443 || candidate.Nodes["reality"].PrivateKey != s.Nodes["reality"].PrivateKey {
		t.Fatal("offline candidate incorrect", err)
	}
	if err := run(context.Background(), append(args, "--out", source)); err == nil {
		t.Fatal("overwrote source")
	}
	if err := run(context.Background(), append(args, "--out", dest)); err == nil {
		t.Fatal("overwrote existing candidate")
	}
	var preview bytes.Buffer
	if err := previewNode(&preview, s, candidate, "reality"); err != nil {
		t.Fatal(err)
	}
	for _, n := range s.Nodes {
		for _, secret := range []string{n.UUID, n.Password, n.PrivateKey, n.ShortID, n.ObfsPassword} {
			if secret != "" && strings.Contains(preview.String(), secret) {
				t.Fatal("preview leaked credentials")
			}
		}
	}
}

func TestNodeInstalledPreviewRejectsPendingEditsAndJournal(t *testing.T) {
	oldPaths := paths
	paths = model.PathsAt(t.TempDir())
	t.Cleanup(func() { paths = oldPaths })
	s := nodeFixture(t)
	body, _ := model.Encode(s)
	for _, path := range []string{paths.State(), paths.Applied()} {
		if err := store.Atomic(path, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"node", "reality", "--port", "4443", "--dry-run"}
	if err := run(context.Background(), args); err != nil {
		t.Fatal(err)
	}
	s.Nodes["ws"].Name = "pending WS edit"
	edited, _ := model.Encode(s)
	if err := store.Atomic(paths.State(), edited, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), args); err == nil {
		t.Fatal("discarded pending edits")
	}
	if b, _ := os.ReadFile(paths.State()); !bytes.Equal(b, edited) {
		t.Fatal("modified pending edits")
	}
	journal := filepath.Join(paths.Data, "transaction", "sentinel")
	if err := store.Atomic(journal, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), args); err == nil {
		t.Fatal("preview ignored journal")
	}
	if b, _ := os.ReadFile(journal); string(b) != "pending" {
		t.Fatal("preview recovered or changed journal")
	}
}

func TestNodeNATMappingPreviewCandidateAndReset(t *testing.T) {
	base := nodeFixture(t)
	for _, kind := range model.Kinds {
		t.Run(kind, func(t *testing.T) {
			o, err := parseNode([]string{kind, "--external-port", "20221"})
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := o.candidate(base)
			if err != nil {
				t.Fatal(err)
			}
			oldServer, err := core.Render(base, paths)
			if err != nil {
				t.Fatal(err)
			}
			server, err := core.Render(candidate, paths)
			if err != nil || !bytes.Equal(server, oldServer) {
				t.Fatal("public mapping changed server listeners", err)
			}
			if base.Nodes[kind].ExternalPort != 0 {
				t.Fatal("source changed")
			}
			var preview bytes.Buffer
			if err = previewNode(&preview, base, candidate, kind); err != nil {
				t.Fatal(err)
			}
			var view struct {
				After struct {
					Port         int
					ExternalPort int `json:"external_port"`
					ClientPort   int `json:"client_port"`
				}
			}
			if err = json.Unmarshal(preview.Bytes(), &view); err != nil {
				t.Fatal(err)
			}
			if view.After.Port != base.Nodes[kind].Port || view.After.ExternalPort != 20221 || view.After.ClientPort != 20221 {
				t.Fatalf("misleading preview: %s", preview.String())
			}
			for _, n := range base.Nodes {
				for _, secret := range []string{n.Password, n.PrivateKey, n.UUID} {
					if secret != "" && strings.Contains(preview.String(), secret) {
						t.Fatal("preview exposed credentials")
					}
				}
			}
			source := filepath.Join(t.TempDir(), "source.json")
			dest := filepath.Join(t.TempDir(), "candidate.json")
			body, _ := model.Encode(base)
			if err = os.WriteFile(source, body, 0600); err != nil {
				t.Fatal(err)
			}
			if err = run(context.Background(), []string{"node", kind, "--external-port", "20221", "--config", source, "--out", dest}); err != nil {
				t.Fatal(err)
			}
			loaded, err := model.Load(dest)
			if err != nil || !reflect.DeepEqual(loaded, candidate) {
				t.Fatal("offline mapping candidate differed", err)
			}
			if now, _ := os.ReadFile(source); !bytes.Equal(now, body) {
				t.Fatal("source overwritten")
			}
			reset, _ := parseNode([]string{kind, "--external-port", "0"})
			restored, err := reset.candidate(candidate)
			if err != nil || !reflect.DeepEqual(restored, base) {
				t.Fatal("0 did not restore listen-port inheritance", err)
			}
		})
	}
	for _, args := range [][]string{
		{"reality", "--external-port", "-1"}, {"hy2", "--external-port", "65536"},
		{"reality", "--external-port", "9443"}, {"reality", "--enabled=false", "--external-port", "20221"},
	} {
		o, err := parseNode(args)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = o.candidate(base); err == nil {
			t.Fatalf("accepted invalid mapping: %v", args)
		}
	}
}
