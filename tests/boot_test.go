package tests

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"vpskit/internal/app"
	"vpskit/internal/model"
	"vpskit/internal/platform"
	"vpskit/internal/store"
)

// This exercises the recovery coordinator, not a real init system or reboot.
func TestBootRecoveryRestoresFilesBeforeRegistrationsWithoutServiceJobs(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "uncommitted", true: "committed-cleanup"}[committed], func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			old, err := model.Encode(fixture(t))
			if err != nil {
				t.Fatal(err)
			}
			put(t, p.State(), old)
			put(t, p.Applied(), old)
			services := &memoryServices{}
			enabled := map[string]bool{"vpskit-core": true, "vpskit-web": false, "vpskit-recover": true, "vpskit-renew.timer": false}
			callbacks := []string{}
			engine := &app.Engine{Paths: p, Services: services}
			engine.Reload = func(context.Context) error {
				callbacks = append(callbacks, "reload")
				if !reflect.DeepEqual(disk(t, p.State()), old) {
					t.Error("reload preceded file recovery")
				}
				return nil
			}
			engine.RestoreEnabled = func(_ context.Context, got map[string]bool) error {
				callbacks = append(callbacks, "enabled")
				if !reflect.DeepEqual(got, enabled) {
					t.Errorf("enabled map changed: %v", got)
				}
				return nil
			}
			engine.RestoreActive = func(context.Context, *model.State, map[string]bool) error {
				t.Error("boot gate synchronously restored active jobs")
				return nil
			}
			roots := []string{p.Etc, p.Lib, p.Exports(), filepath.Join(p.Data, "site"), p.Self}
			tx, err := store.BeginWithOverrides(engine.JournalDir(), roots, map[string]bool{"vpskit-core": true}, enabled, map[string]store.SavedFile{p.State(): {Data: old, Mode: 0600}})
			if err != nil {
				t.Fatal(err)
			}
			candidate := []byte("uncommitted candidate")
			put(t, p.State(), candidate)
			if committed {
				// Persist the boundary immediately before cleanup, without calling Finish,
				// whose successful cleanup would remove the evidence under test.
				tx.Journal.Committed = true
				data, err := json.Marshal(tx.Journal)
				if err != nil {
					t.Fatal(err)
				}
				put(t, filepath.Join(tx.Dir, "journal.json"), data)
			}
			if err := engine.RecoverBoot(context.Background()); err != nil {
				t.Fatal(err)
			}
			want := old
			if committed {
				want = candidate
			}
			if !reflect.DeepEqual(disk(t, p.State()), want) {
				t.Error("boot recovery crossed the commit boundary")
			}
			if len(services.events) != 0 {
				t.Errorf("boot recovery called lifecycle/nft operations: %v", services.events)
			}
			if committed {
				if len(callbacks) != 0 {
					t.Errorf("committed cleanup restored old registrations: %v", callbacks)
				}
			} else if !reflect.DeepEqual(callbacks, []string{"reload", "enabled"}) {
				t.Errorf("callback ordering: %v", callbacks)
			}
			if _, err := os.Stat(engine.JournalDir()); !os.IsNotExist(err) {
				t.Errorf("completed recovery retained journal: %v", err)
			}
		})
	}
}

func TestBootRecoveryRetainsJournalWhenReloadFails(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	put(t, p.State(), []byte("old"))
	engine := &app.Engine{Paths: p, Services: &memoryServices{}, Reload: func(context.Context) error { return errors.New("reload unavailable") }}
	roots := []string{p.Etc, p.Lib, p.Exports(), filepath.Join(p.Data, "site"), p.Self}
	if _, err := store.Begin(engine.JournalDir(), roots, nil, nil); err != nil {
		t.Fatal(err)
	}
	put(t, p.State(), []byte("candidate"))
	if err := engine.RecoverBoot(context.Background()); err == nil {
		t.Fatal("failed reload accepted")
	}
	if _, err := os.Stat(engine.JournalDir()); err != nil {
		t.Fatal("failed recovery lost journal", err)
	}
	engine.Reload = func(context.Context) error { return nil }
	if err := engine.RecoverBoot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if string(disk(t, p.State())) != "old" {
		t.Fatal("retry did not restore old files")
	}
}

func TestBootGatePrecedesDependentsAndApplyStopKeepsRenewalCaller(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			files, err := platform.ServiceFiles(model.PathsAt(t.TempDir()), init)
			if err != nil {
				t.Fatal(err)
			}
			found := 0
			for path, raw := range files {
				name := filepath.Base(path)
				text := string(raw)
				if name == "vpskit-recover" || name == "vpskit-recover.service" {
					found++
					if !strings.Contains(text, "recover-boot") || strings.Contains(text, "hop-apply") {
						t.Errorf("unsafe recovery gate %s", name)
					}
				}
				for _, dependent := range []string{"core", "web", "hop"} {
					if name != "vpskit-"+dependent && name != "vpskit-"+dependent+".service" {
						continue
					}
					if init == "systemd" {
						if !strings.Contains(text, "Requires=vpskit-recover.service") || !strings.Contains(text, "After=") || !strings.Contains(text, "vpskit-recover.service") {
							t.Errorf("missing gate dependency: %s", name)
						}
					} else if !strings.Contains(text, "need net vpskit-recover") {
						t.Errorf("missing OpenRC gate: %s", name)
					}
				}
			}
			if found != 1 {
				t.Errorf("recovery gates=%d", found)
			}
			calls := []string{}
			manager := &platform.Manager{Paths: model.PathsAt(t.TempDir()), Init: init, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				return nil, nil
			}}
			if err := manager.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
			for _, call := range calls {
				if strings.Contains(call, "vpskit-recover") || strings.Contains(call, "vpskit-renew.service") {
					t.Errorf("apply stops gate/renew caller: %s", call)
				}
			}
		})
	}
}

// Compute the dependency closure from the exact generated service definitions.
// Enable flags and unit definitions are frozen before recovery: changing the
// enabled map in the gate must not be mistaken for scheduling another job.
func bootClosure(t *testing.T, files map[string][]byte, init string, enabled map[string]bool) map[string]bool {
	t.Helper()
	definitions := map[string]string{}
	for path, raw := range files {
		definitions[strings.TrimSuffix(filepath.Base(path), ".service")] = string(raw)
	}
	queued := map[string]bool{}
	pending := []string{}
	for name, on := range enabled {
		if on && definitions[name] != "" {
			pending = append(pending, name)
		}
	}
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		if queued[name] {
			continue
		}
		queued[name] = true
		for _, line := range strings.Split(definitions[name], "\n") {
			line = strings.TrimSpace(line)
			deps := ""
			if init == "systemd" {
				if strings.HasPrefix(line, "Requires=") || strings.HasPrefix(line, "Wants=") {
					deps = strings.SplitN(line, "=", 2)[1]
				}
			} else {
				if strings.HasPrefix(line, "need ") {
					deps = strings.TrimPrefix(line, "need ")
				}
			}
			for _, dep := range strings.Fields(deps) {
				dep = strings.TrimSuffix(dep, ".service")
				if definitions[dep] != "" {
					pending = append(pending, dep)
				}
			}
		}
	}
	return queued
}

// bootOrder models only managed units and fails on an ordering cycle. It reads
// After/Before (systemd) and need/after/before (OpenRC) from the frozen files;
// the recovery gate cannot enqueue a missing dependency as a side effect.
func bootOrder(t *testing.T, files map[string][]byte, init string, queued map[string]bool) []string {
	t.Helper()
	prerequisites := map[string]map[string]bool{}
	for name, on := range queued {
		if on {
			prerequisites[name] = map[string]bool{}
		}
	}
	edge := func(earlier, later string) {
		earlier = strings.TrimSuffix(earlier, ".service")
		later = strings.TrimSuffix(later, ".service")
		if queued[earlier] && queued[later] {
			prerequisites[later][earlier] = true
		}
	}
	for path, raw := range files {
		name := strings.TrimSuffix(filepath.Base(path), ".service")
		if !queued[name] {
			continue
		}
		text := string(raw)
		if init == "openrc" {
			text = strings.NewReplacer("depend() {", "", ";", "\n", "}", "\n").Replace(text)
		}
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			direction, deps := "", ""
			if init == "systemd" {
				if strings.HasPrefix(line, "After=") {
					direction, deps = "after", strings.TrimPrefix(line, "After=")
				}
				if strings.HasPrefix(line, "Before=") {
					direction, deps = "before", strings.TrimPrefix(line, "Before=")
				}
			} else {
				for _, directive := range []string{"need ", "after ", "before "} {
					if strings.HasPrefix(line, directive) {
						direction, deps = strings.TrimSpace(directive), strings.TrimPrefix(line, directive)
					}
				}
			}
			for _, dep := range strings.Fields(deps) {
				if direction == "before" {
					edge(name, dep)
				} else {
					edge(dep, name)
				}
			}
		}
	}
	var order []string
	done := map[string]bool{}
	for len(order) < len(prerequisites) {
		ready := []string{}
		for name, deps := range prerequisites {
			if done[name] {
				continue
			}
			ok := true
			for dep := range deps {
				if !done[dep] {
					ok = false
				}
			}
			if ok {
				ready = append(ready, name)
			}
		}
		if len(ready) == 0 {
			t.Fatalf("boot service ordering deadlock: %v; completed %v", prerequisites, order)
		}
		sort.Strings(ready)
		for _, name := range ready {
			order = append(order, name)
			done[name] = true
		}
	}
	return order
}

func TestBootGraphRestoresOldWebAndHopAfterCandidateDisabledThem(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		for _, crash := range []string{"before-commit", "committed-before-cleanup"} {
			t.Run(init+"/"+crash, func(t *testing.T) {
				p := model.PathsAt(t.TempDir())
				old := fixture(t)
				old.Nodes["hy2"].Hop = "20000-20100"
				if err := model.Validate(old); err != nil {
					t.Fatal(err)
				}
				oldBytes, _ := model.Encode(old)
				for _, path := range []string{p.State(), p.Applied(), filepath.Join(p.Etc, "running-state.json")} {
					put(t, path, oldBytes)
				}
				files, err := platform.ServiceFiles(p, init)
				if err != nil {
					t.Fatal(err)
				}
				extra := []string{}
				for path, raw := range files {
					extra = append(extra, path)
					put(t, path, append(append([]byte{}, raw...), []byte("\n# previous service definition\n")...))
				}
				oldEnabled := map[string]bool{"vpskit-recover": true, "vpskit-core": true, "vpskit-web": true, "vpskit-hop": true, "vpskit-renew.timer": true}
				enabled := map[string]bool{}
				for name, on := range oldEnabled {
					enabled[name] = on
				}
				calls := []string{}
				manager := &platform.Manager{Paths: p, Init: init, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
					call := name + " " + strings.Join(args, " ")
					calls = append(calls, call)
					if name == "systemctl" && (args[0] == "enable" || args[0] == "disable") {
						enabled[strings.TrimSuffix(args[1], ".service")] = args[0] == "enable"
					}
					if name == "rc-update" && (args[0] == "add" || args[0] == "del") {
						enabled[args[1]] = args[0] == "add"
					}
					return nil, nil
				}}
				engine := &app.Engine{Paths: p, Services: manager, ExtraRoots: extra, Reload: manager.Reload, RestoreEnabled: manager.RestoreEnabled}
				roots := []string{p.Etc, p.Lib, p.Exports(), filepath.Join(p.Data, "site"), p.Self}
				roots = append(roots, extra...)
				tx, err := store.Begin(engine.JournalDir(), roots, map[string]bool{"vpskit-core": true, "vpskit-web": true}, oldEnabled)
				if err != nil {
					t.Fatal(err)
				}
				// Install the candidate definitions inside the same durable transaction.
				for path, raw := range files {
					put(t, path, raw)
				}
				candidate := model.Clone(old)
				candidate.RealityMode = "external"
				candidate.External = model.External{Server: "198.51.100.2", Port: 443, SNI: "target.example.com"}
				candidate.Nodes["ws"].Enabled = false
				candidate.Nodes["hy2"].Hop = ""
				if err = model.Validate(candidate); err != nil {
					t.Fatal(err)
				}
				candidateBytes, _ := model.Encode(candidate)
				put(t, p.State(), candidateBytes)
				put(t, filepath.Join(p.Etc, "running-state.json"), candidateBytes)
				if err = manager.Enable(context.Background(), candidate); err != nil {
					t.Fatal(err)
				}
				if enabled["vpskit-web"] || enabled["vpskit-hop"] {
					t.Fatal("did not reach candidate enable crash boundary")
				}
				if crash == "committed-before-cleanup" {
					put(t, p.Applied(), candidateBytes)
					tx.Journal.Committed = true
					raw, _ := json.Marshal(tx.Journal)
					put(t, filepath.Join(tx.Dir, "journal.json"), raw)
				}
				queued := bootClosure(t, files, init, enabled)
				for _, name := range []string{"vpskit-recover", "vpskit-core", "vpskit-web", "vpskit-hop"} {
					if !queued[name] {
						t.Fatalf("disabled candidate omitted %s from initial boot graph", name)
					}
				}
				order := bootOrder(t, files, init, queued)
				index := map[string]int{}
				for i, name := range order {
					index[name] = i
				}
				for _, name := range []string{"vpskit-web", "vpskit-hop"} {
					if index["vpskit-recover"] >= index[name] || index[name] >= index["vpskit-core"] {
						t.Fatalf("boot graph does not order recovery, %s, core: %v", name, order)
					}
				}
				calls = nil
				if err = engine.RecoverBoot(context.Background()); err != nil {
					t.Fatal(err)
				}
				for _, call := range calls {
					if strings.Contains(call, " start ") || strings.Contains(call, " stop ") || strings.Contains(call, " restart ") {
						t.Fatalf("gate waited on itself or a service: %s", call)
					}
				}
				needed, err := app.ServiceNeeded(p, "web")
				if err != nil {
					t.Fatal(err)
				}
				applied, err := model.Load(p.Applied())
				if err != nil {
					t.Fatal(err)
				}
				rules, err := platform.HopRules(applied)
				if err != nil {
					t.Fatal(err)
				}
				committed := crash == "committed-before-cleanup"
				for path, raw := range files {
					want := string(raw)
					if !committed {
						want += "\n# previous service definition\n"
					}
					if string(disk(t, path)) != want {
						t.Fatalf("service definition crossed commit boundary: %s", path)
					}
				}
				if needed == committed {
					t.Fatalf("post-gate web decision wrong: needed=%v committed=%v", needed, committed)
				}
				if (rules != "") == committed {
					t.Fatalf("post-gate hop decision wrong: %q committed=%v", rules, committed)
				}
				if !committed {
					if !enabled["vpskit-web"] || !enabled["vpskit-hop"] {
						t.Fatal("old enable state not restored")
					}
					if string(disk(t, filepath.Join(p.Etc, "running-state.json"))) != string(oldBytes) {
						t.Fatal("old running topology not restored")
					}
				}
				if _, err = os.Stat(engine.JournalDir()); !os.IsNotExist(err) {
					t.Fatal("recovered journal remains")
				}
				// Reboot again with the restored registrations and no journal.
				if err = engine.RecoverBoot(context.Background()); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
