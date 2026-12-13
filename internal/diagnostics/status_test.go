package diagnostics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpskit/internal/model"
	"vpskit/internal/platform"
	"vpskit/internal/store"
)

func TestReadOnlyStatus(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	s, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server, s.Domain, s.Nodes["ws"].Host = "192.0.2.1", "origin.example.org", "ws.example.org"
	s.Subscription, err = model.NewSubscription()
	if err != nil {
		t.Fatal(err)
	}
	s.Subscription.Port = 18443
	s.Subscription.ExternalPort = 28443
	s.Nodes["reality"].ExternalPort = 24430
	s.Email = "operator@example.org"
	if err = model.Validate(s); err != nil {
		t.Fatal(err)
	}
	data, _ := model.Encode(s)
	journal := filepath.Join(p.Data, "transaction", "journal.json")
	pair := filepath.Join(filepath.Dir(p.Cert()), ".vpskit-pair-rollback.json")
	state := map[string][]byte{p.Applied(): data, p.State(): data, filepath.Join(p.Etc, "cloudflare-token"): []byte("never-print-this-value"), journal: []byte("leave-alone"), pair: []byte("leave-alone")}
	for name, body := range state {
		if err = store.Atomic(name, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := &platform.Manager{Paths: p, Init: "systemd", Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "systemctl" && args[0] == "is-active":
			return []byte("active"), nil
		case name == "uname":
			return []byte("6.1.0-microsoft"), nil
		case name == "sysctl" && args[0] == "-n":
			if args[1] == "net.core.default_qdisc" {
				return nil, errors.New("not visible")
			}
			return []byte("bbr"), nil
		default:
			t.Fatalf("unexpected system operation %s %v", name, args)
			return nil, nil
		}
	}}
	r, err := Collect(context.Background(), m)
	if err != nil || !r.Transaction || r.Editable != "applied" || r.Sub == nil || r.Sub.Port != 28443 || r.CF != "present" || r.TLS.Status != "missing" || r.TLS.Scheduled == nil || !*r.TLS.Scheduled || r.TCP == nil || r.TCP.Queue != "未知" || r.Kernel == nil || !r.Kernel.HostManaged {
		t.Fatal(r, err)
	}
	var b bytes.Buffer
	r.WriteText(&b)
	if err = json.NewEncoder(&b).Encode(r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "公网 24430") || !strings.Contains(b.String(), "vpskit recover") {
		t.Fatal("missing mapping or pending transaction")
	}
	for _, secret := range []string{s.Subscription.Token, s.Nodes["reality"].UUID, s.Nodes["reality"].PrivateKey, s.Nodes["hy2"].Password, s.Nodes["ws"].Path, s.Email, "never-print-this-value"} {
		if secret != "" && strings.Contains(b.String(), secret) {
			t.Fatal("private field in report")
		}
	}
	for name, body := range state {
		got, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatal("status changed a managed file", err)
		}
	}
	m.Run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("raw system error") }
	r, err = Collect(context.Background(), m)
	if err == nil || strings.Contains(err.Error(), "raw system error") || r.TCP != nil || r.Kernel != nil || r.Sub == nil || r.TLS.Scheduled != nil {
		t.Fatal("partial results lost or error leaked", err)
	}
}
