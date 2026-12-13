package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpskit/internal/client"
	"vpskit/internal/model"
)

// Opt in with a prebuilt executable. This test never builds or downloads a binary.
func TestCLIOfflineLifecycle(t *testing.T) {
	binary := os.Getenv("VPSKIT_TEST_BINARY")
	if binary == "" {
		t.Skip("set VPSKIT_TEST_BINARY to a prebuilt local CLI to test version/init/validate/render")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(binary)
	if err != nil || info.IsDir() {
		t.Fatalf("VPSKIT_TEST_BINARY is not a file: %v", err)
	}
	run := func(success bool, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, binary, args...)
		command.Dir = t.TempDir()
		output, err := command.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatalf("CLI %v timed out", args)
		}
		if success && err != nil {
			t.Fatalf("CLI %v failed: %v: %s", args, err, output)
		}
		if !success && err == nil {
			t.Fatalf("CLI %v accepted invalid input: %s", args, output)
		}
		return output
	}
	if output := run(true, "version"); !bytes.Contains(output, []byte(model.Version)) {
		t.Errorf("version output missing %s", model.Version)
	}
	dir := t.TempDir()
	template := filepath.Join(dir, "template.json")
	run(true, "init", "--out", template)
	initial, err := model.Load(template)
	if err != nil {
		t.Fatal(err)
	}
	if initial.Server != "" || initial.Domain != "" {
		t.Error("init should create editable blank template")
	}
	for _, kind := range model.Kinds {
		if initial.Nodes[kind] == nil || !initial.Nodes[kind].Enabled {
			t.Errorf("init missing enabled %s", kind)
		}
	}
	s := fixture(t)
	config := filepath.Join(dir, "valid.json")
	data, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	run(true, "validate", "--config", config)
	var build struct{ Version, Channel, Commit, Platform string }
	if err := json.Unmarshal(run(true, "version", "--json"), &build); err != nil || build.Version != model.Version || build.Commit == "" || build.Channel == "" || build.Platform == "" {
		t.Fatal(build, err)
	}
	for _, tc := range []struct {
		scope string
		args  []string
	}{
		{"exports", []string{"node", "reality", "--name", "newname"}},
		{"activate", []string{"domain", "set", "--domain", "new.example.org"}},
		{"activate", []string{"subscription", "enable", "--port", "18443"}},
	} {
		data := run(true, append(tc.args, "--config", config, "--dry-run")...)
		var view struct {
			Plan struct {
				Scope   string
				Restart bool `json:"restart_services"`
			}
		}
		if err := json.Unmarshal(data, &view); err != nil || view.Plan.Scope != tc.scope || view.Plan.Restart != (tc.scope == "activate") {
			t.Fatalf("preview %v: %v %s", tc.args, err, data)
		}
		if bytes.Contains(data, []byte(s.Nodes["reality"].PrivateKey)) || bytes.Contains(data, []byte("\"token\"")) {
			t.Fatal("private field in preview")
		}
	}
	preview := run(true, "node", "reality", "--port", "4443", "--config", config, "--dry-run")
	if bytes.Contains(preview, []byte(s.Nodes["reality"].PrivateKey)) {
		t.Fatal("CLI preview exposed private key")
	}
	candidateFile := filepath.Join(dir, "candidate.json")
	run(true, "node", "reality", "--port", "4443", "--config", config, "--out", candidateFile)
	candidate, err := model.Load(candidateFile)
	if err != nil || candidate.Nodes["reality"].Port != 4443 || candidate.Nodes["reality"].UUID != s.Nodes["reality"].UUID {
		t.Fatal("CLI candidate changed credentials or lost port", err)
	}
	run(true, "validate", "--config", candidateFile)
	run(false, "node", "reality", "--enabled=false", "--config", config, "--out", config)
	if unchanged, _ := os.ReadFile(config); !bytes.Equal(unchanged, data) {
		t.Fatal("CLI node modified input")
	}
	out := filepath.Join(dir, "export")
	run(true, "render", "--config", config, "--out", out)
	expected, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range expected {
		// The contract permits CLI packaging directories; file basenames must be unique.
		var matches []string
		if err := filepath.WalkDir(out, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !entry.IsDir() && entry.Name() == name {
				matches = append(matches, path)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if len(matches) != 1 {
			t.Errorf("render produced %d copies of %s", len(matches), name)
			continue
		}
		got, err := os.ReadFile(matches[0])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("CLI export %s differs from client.Render", name)
		}
	}
	foundServer := false
	if err := filepath.WalkDir(out, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var config map[string]any
		if json.Unmarshal(raw, &config) != nil {
			return nil
		}
		inbounds, ok := config["inbounds"].([]any)
		if !ok {
			return nil
		}
		for _, inbound := range inbounds {
			m, ok := inbound.(map[string]any)
			if ok && m["type"] == "anytls" {
				foundServer = true
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !foundServer {
		t.Error("offline render omitted AnyTLS server inbound")
	}
	s.Nodes["anytls"].Port = 443
	bad, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, bad, 0600); err != nil {
		t.Fatal(err)
	}
	run(false, "validate", "--config", config)
	rejectedOut := filepath.Join(dir, "rejected")
	run(false, "render", "--config", config, "--out", rejectedOut)
	entries, err := os.ReadDir(rejectedOut)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Error("invalid topology left partial render artifacts")
	}
	after, err := os.ReadFile(template)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := model.Load(template); err != nil || len(after) == 0 {
		t.Error("offline commands damaged original template")
	}
}
