package tests

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"vpskit/internal/app"
	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/store"
)

type memoryServices struct {
	fail    string
	events  []string
	started *model.State
}

func (m *memoryServices) step(name string) error {
	m.events = append(m.events, name)
	if m.fail == name {
		m.fail = ""
		return errors.New("injected " + name + " failure")
	}
	return nil
}
func (m *memoryServices) Status(context.Context) (map[string]bool, error) {
	return map[string]bool{"vpskit-core": true, "vpskit-web": true}, nil
}
func (m *memoryServices) Stop(context.Context) error { return m.step("stop") }
func (m *memoryServices) Start(_ context.Context, s *model.State) error {
	if err := m.step("start"); err != nil {
		return err
	}
	m.started = model.Clone(s)
	return nil
}
func (m *memoryServices) Healthy(context.Context, *model.State) error { return m.step("healthy") }
func (m *memoryServices) Hop(context.Context, *model.State) error     { return m.step("hop") }
func (m *memoryServices) ClearHop(context.Context) error              { return m.step("clear-hop") }
func (m *memoryServices) Enable(context.Context, *model.State) error  { return m.step("enable") }

func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
func disk(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestApplyFailureRestoresCommittedTopologyAndInstallationAssets(t *testing.T) {
	for _, failure := range []string{"prepare", "check", "stop", "hop", "start", "healthy", "enable"} {
		t.Run(failure, func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			serviceFile := filepath.Join(filepath.Dir(p.Etc), "systemd", "system", "vpskit-core.service")
			extraRoots := []string{filepath.Dir(serviceFile)}
			baseline := fixture(t)
			baselineBytes, err := model.Encode(baseline)
			if err != nil {
				t.Fatal(err)
			}
			server, err := core.Render(baseline, p)
			if err != nil {
				t.Fatal(err)
			}
			exports, err := client.Render(baseline)
			if err != nil {
				t.Fatal(err)
			}
			put(t, p.State(), baselineBytes)
			put(t, p.Applied(), baselineBytes)
			put(t, p.Config(), server)
			for name, data := range exports {
				put(t, filepath.Join(p.Exports(), name), data)
			}
			assets := map[string][]byte{
				p.Core(): []byte("old-core"), p.Self: []byte("old-manager"), serviceFile: []byte("old-service"),
				p.Cert(): []byte("old-certificate"), p.Key(): []byte("old-key"),
				filepath.Join(p.Data, "site", "index.html"): []byte("old-site"),
			}
			for path, data := range assets {
				put(t, path, data)
			}
			edited := model.Clone(baseline)
			edited.Nodes["reality"].Port = 4443
			editedBytes, err := model.Encode(edited)
			if err != nil {
				t.Fatal(err)
			}
			// Reproduce the old bug: state has already been edited before Apply starts.
			put(t, p.State(), editedBytes)
			services := &memoryServices{}
			if failure != "prepare" && failure != "check" {
				services.fail = failure
			}
			restoredEnabled := false
			reloaded := false
			engine := &app.Engine{
				Paths: p, Services: services, ExtraRoots: extraRoots,
				Check: func(context.Context, string, string) error {
					if failure == "check" {
						return errors.New("injected check failure")
					}
					return nil
				},
				Reload:         func(context.Context) error { reloaded = true; return nil },
				Enabled:        func(context.Context) (map[string]bool, error) { return map[string]bool{"vpskit-core": true}, nil },
				RestoreEnabled: func(_ context.Context, v map[string]bool) error { restoredEnabled = v["vpskit-core"]; return nil },
			}
			err = engine.Apply(context.Background(), edited, app.Options{Prepare: func(context.Context) error {
				for path := range assets {
					put(t, path, []byte("candidate-asset"))
				}
				put(t, filepath.Join(p.Exports(), "candidate-only.txt"), []byte("candidate"))
				if failure == "prepare" {
					return errors.New("injected prepare failure")
				}
				return nil
			}})
			if err == nil {
				t.Fatal("injected failure was accepted")
			}
			for name, want := range map[string][]byte{p.State(): baselineBytes, p.Applied(): baselineBytes, p.Config(): server} {
				if got := disk(t, name); !reflect.DeepEqual(got, want) {
					t.Errorf("rollback changed committed %s", name)
				}
			}
			for path, want := range assets {
				if got := disk(t, path); !reflect.DeepEqual(got, want) {
					t.Errorf("rollback did not restore %s", path)
				}
			}
			for name, want := range exports {
				if got := disk(t, filepath.Join(p.Exports(), name)); !reflect.DeepEqual(got, want) {
					t.Errorf("rollback changed export %s", name)
				}
			}
			if _, err := os.Stat(filepath.Join(p.Exports(), "candidate-only.txt")); !os.IsNotExist(err) {
				t.Error("candidate-only artifact survived rollback")
			}
			if !restoredEnabled || !reloaded {
				t.Error("rollback omitted daemon reload or enabled-state callback")
			}
			if failure == "prepare" || failure == "check" {
				if len(services.events) != 0 {
					t.Errorf("services touched before candidate accepted: %v", services.events)
				}
			} else if services.started == nil || services.started.Nodes["reality"].Port != 443 {
				t.Error("rollback did not restart last committed listener on443")
			}
			if _, err := os.Stat(engine.JournalDir()); !os.IsNotExist(err) {
				t.Errorf("successful rollback left transaction journal: %v", err)
			}
		})
	}
}

func TestRecoverInterruptedTransactionUsesAppliedState(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	original := fixture(t)
	data, err := model.Encode(original)
	if err != nil {
		t.Fatal(err)
	}
	put(t, p.State(), data)
	put(t, p.Applied(), data)
	put(t, p.Config(), []byte("old-server"))
	roots := []string{p.Etc, p.Lib, p.Exports(), filepath.Join(p.Data, "site"), p.Self}
	services := &memoryServices{}
	engine := &app.Engine{Paths: p, Services: services}
	transaction, err := store.Begin(engine.JournalDir(), roots, map[string]bool{"vpskit-core": true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := transaction.Override(p.State(), data, 0600); err != nil {
		t.Fatal(err)
	}
	// The first live configuration write occurs only after persisting Switching.
	if err := transaction.SetPhase(store.Switching); err != nil {
		t.Fatal(err)
	}
	put(t, p.State(), []byte("interrupted candidate"))
	put(t, p.Config(), []byte("candidate-server"))
	put(t, filepath.Join(p.Exports(), "partial.txt"), []byte("partial"))
	// No deferred rollback: Recover represents the next management process.
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(disk(t, p.State()), data) || !reflect.DeepEqual(disk(t, p.Applied()), data) {
		t.Error("recovery lost committed state")
	}
	if string(disk(t, p.Config())) != "old-server" {
		t.Error("recovery kept candidate server")
	}
	if services.started == nil || services.started.Nodes["reality"].Port != 443 {
		t.Error("recovery did not restart old topology")
	}
	if _, err := os.Stat(filepath.Join(p.Exports(), "partial.txt")); !os.IsNotExist(err) {
		t.Error("partial export survived recovery")
	}
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatalf("second Recover should be a no-op: %v", err)
	}
}
