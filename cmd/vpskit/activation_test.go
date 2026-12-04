package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"vpskit/internal/app"
	"vpskit/internal/model"
	"vpskit/internal/platform"
	"vpskit/internal/store"
)

type activationServices struct{ fail bool }

func (*activationServices) Status(context.Context) (map[string]bool, error) {
	return map[string]bool{}, nil
}
func (*activationServices) Stop(context.Context) error                { return nil }
func (*activationServices) Start(context.Context, *model.State) error { return nil }
func (s *activationServices) Healthy(context.Context, *model.State) error {
	if s.fail {
		return errors.New("candidate did not start")
	}
	return nil
}
func (*activationServices) Hop(context.Context, *model.State) error    { return nil }
func (*activationServices) ClearHop(context.Context) error             { return nil }
func (*activationServices) Enable(context.Context, *model.State) error { return nil }

func TestManagerUpdateCommitsOrRestoresExecutableAndUnitsTogether(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "commit", true: "rollback"}[fail], func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			s, err := model.New()
			if err != nil {
				t.Fatal(err)
			}
			s.Server, s.Domain, s.Nodes["ws"].Host = "192.0.2.10", "origin.example.com", "ws.example.com"
			b, err := model.Encode(s)
			if err != nil {
				t.Fatal(err)
			}
			put := func(path string, b []byte) {
				t.Helper()
				if err := store.Atomic(path, b, 0700); err != nil {
					t.Fatal(err)
				}
			}
			put(p.Applied(), b)
			put(p.State(), b)
			put(p.Self, []byte("previous manager"))
			put(p.Core(), []byte("unchanged core"))
			source := filepath.Join(t.TempDir(), "new-manager")
			put(source, []byte("candidate manager"))
			files, err := platform.ServiceFiles(p, "systemd")
			if err != nil {
				t.Fatal(err)
			}
			var extra []string
			for path := range files {
				extra = append(extra, path)
				put(path, []byte("previous unit"))
			}
			m := &platform.Manager{Paths: p, Init: "systemd", Run: func(context.Context, string, ...string) ([]byte, error) { return nil, nil }}
			e := &app.Engine{Paths: p, Services: &activationServices{fail: fail}, ExtraRoots: extra, Check: func(context.Context, string, string) error { return nil }}
			err = e.Apply(context.Background(), s, app.Options{Prepare: func(ctx context.Context) error { return refreshManager(ctx, m, source) }})
			if (err != nil) != fail {
				t.Fatalf("apply fail=%t: %v", fail, err)
			}
			want := "candidate manager"
			if fail {
				want = "previous manager"
			}
			if got, _ := os.ReadFile(p.Self); string(got) != want {
				t.Fatalf("manager=%q want %q", got, want)
			}
			if got, _ := os.ReadFile(p.Core()); string(got) != "unchanged core" {
				t.Fatal("manager update changed core")
			}
			for path, body := range files {
				if fail {
					body = []byte("previous unit")
				}
				if got, _ := os.ReadFile(path); string(got) != string(body) {
					t.Fatalf("unit did not follow transaction: %s", path)
				}
			}
		})
	}
}

func TestInitCompleteCertificateOptionsAndRejectExtraArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.json")
	args := []string{"--out", path, "--server", "192.0.2.10", "--domain", "origin.example.com", "--email", "admin@example.com", "--certificate-mode", "files"}
	if err := initConfig(args); err != nil {
		t.Fatal(err)
	}
	s, err := model.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Email != "admin@example.com" || s.CertificateMode != "files" {
		t.Fatal("certificate options were lost")
	}
	if err := run(context.Background(), []string{"validate", "--config", path, "unexpected"}); err == nil {
		t.Fatal("ignored extra argument")
	}
	if err := run(context.Background(), []string{"configure", "--typo"}); err == nil {
		t.Fatal("ignored configure flag")
	}
}

func TestConfigureReinstallsCoreAfterNonPurgeUninstall(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	if err := store.Atomic(p.Applied(), []byte("retained state"), 0600); err != nil {
		t.Fatal(err)
	}
	if need, err := configureNeedsCore(p, false); err != nil || !need {
		t.Fatalf("retained deployment cannot reinstall: %t %v", need, err)
	}
	if err := store.Atomic(p.Core(), []byte("existing core"), 0700); err != nil {
		t.Fatal(err)
	}
	if need, err := configureNeedsCore(p, false); err != nil || need {
		t.Fatalf("manager update would redownload core: %t %v", need, err)
	}
}
