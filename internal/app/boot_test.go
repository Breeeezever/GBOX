package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"vpskit/internal/model"
	"vpskit/internal/store"
)

func TestServiceNeededUsesRunningSnapshotAndFailsClosed(t *testing.T) {
	p, s := fixture(t)
	old, _ := model.Encode(s)
	put(t, p.Applied(), old)
	running := filepath.Join(p.Etc, "running-state.json")
	if _, err := ServiceNeeded(p, "web"); err == nil {
		t.Fatal("silently fell back to applied snapshot")
	}
	put(t, running, old)
	if needed, err := ServiceNeeded(p, "web"); err != nil || !needed {
		t.Fatalf("self+WS needs web: %v %v", needed, err)
	}
	s.RealityMode = "external"
	s.External = model.External{Server: "203.0.113.10", Port: 443, SNI: "target.example.com"}
	s.Nodes["ws"].Enabled = false
	candidate, _ := model.Encode(s)
	put(t, running, candidate)
	if needed, err := ServiceNeeded(p, "web"); err != nil || needed {
		t.Fatalf("external-only should not run web: %v %v", needed, err)
	}
	if _, err := ServiceNeeded(p, "web; start ssh"); err == nil {
		t.Fatal("accepted arbitrary service name")
	}
	put(t, running, []byte("{broken"))
	if _, err := ServiceNeeded(p, "web"); err == nil {
		t.Fatal("invalid snapshot skipped web without error")
	}
	if err := os.Remove(running); err != nil {
		t.Fatal(err)
	}
	if _, err := ServiceNeeded(p, "web"); err == nil {
		t.Fatal("missing snapshot skipped web without error")
	}
}

func TestBootActivationBypassIsQualifiedAndRevokedDuringRecovery(t *testing.T) {
	p, s := fixture(t)
	raw, _ := model.Encode(s)
	put(t, p.Applied(), raw)
	e := &Engine{Paths: p, Services: &fakeServices{}}
	tx, err := store.Begin(e.JournalDir(), e.roots(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.ActivationOwnedBy(os.Getpid()) {
		t.Fatal("unvalidated preparation may bypass the boot gate")
	}
	if err = tx.MarkActivating(); err != nil {
		t.Fatal(err)
	}
	if !e.ActivationOwnedBy(os.Getpid()) || e.ActivationOwnedBy(os.Getpid()+1) || e.ActivationOwnedBy(0) {
		t.Fatal("gate does not require the exact activating owner")
	}
	tx.Journal.Committed = true
	data, _ := json.Marshal(tx.Journal)
	put(t, filepath.Join(tx.Dir, "journal.json"), data)
	if e.ActivationOwnedBy(os.Getpid()) {
		t.Fatal("a committed cleanup journal authorizes activation")
	}
	tx.Journal.Committed = false
	data, _ = json.Marshal(tx.Journal)
	put(t, filepath.Join(tx.Dir, "journal.json"), data)
	e.Reload = func(context.Context) error {
		if e.ActivationOwnedBy(os.Getpid()) {
			t.Error("boot file recovery retained activation bypass")
		}
		return errors.New("reload interrupted")
	}
	if err = e.RecoverBoot(context.Background()); err == nil {
		t.Fatal("reload error ignored")
	}
	if e.ActivationOwnedBy(os.Getpid()) {
		t.Fatal("failed boot recovery still permits activation bypass")
	}
	e.Reload = nil
	if err = e.RecoverBoot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.ActivationOwnedBy(os.Getpid()) {
		t.Fatal("cleaned journal permits activation")
	}
}

// Model the init dependency pull without spawning a child process or taking a
// real flock. The command's busy branch must test this authorization before it
// attempts to read Applied or perform any nft operation.
type bootActivationServices struct {
	*fakeServices
	hopState *model.State
	onStart  func(*model.State)
}

func (f *bootActivationServices) Hop(ctx context.Context, s *model.State) error {
	f.hopState = model.Clone(s)
	return f.fakeServices.Hop(ctx, s)
}

func (f *bootActivationServices) Start(ctx context.Context, s *model.State) error {
	f.onStart(s)
	return f.fakeServices.Start(ctx, s)
}

func TestBootDependencyPullDuringFreshApplyAndRollback(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh", true: "rollback"}[rollback], func(t *testing.T) {
			p, old := fixture(t)
			old.Nodes["hy2"].Hop = "20000-20100"
			oldRaw, _ := model.Encode(old)
			if rollback {
				for _, path := range []string{p.State(), p.Applied(), filepath.Join(p.Etc, "running-state.json")} {
					put(t, path, oldRaw)
				}
			}
			candidate := model.Clone(old)
			candidate.RealityMode = "external"
			candidate.External = model.External{Server: "203.0.113.10", Port: 443, SNI: "target.example.com"}
			candidate.Nodes["ws"].Enabled = false
			candidate.Nodes["hy2"].Hop = ""
			f := &bootActivationServices{fakeServices: &fakeServices{}}
			if rollback {
				f.fail = "start"
			}
			e := &Engine{Paths: p, Services: f, Check: func(context.Context, string, string) error { return nil }}
			starts := 0
			f.onStart = func(s *model.State) {
				starts++
				if !e.ActivationOwnedBy(os.Getpid()) || e.ActivationOwnedBy(os.Getpid()+1) {
					t.Fatal("init dependency pull lacks qualified activation bypass")
				}
				needed, err := ServiceNeeded(p, "web")
				if err != nil || needed != model.NeedsWeb(s) {
					t.Fatalf("guard did not observe activating snapshot: %v %v", needed, err)
				}
				if f.hopState == nil || f.hopState.Nodes["hy2"].Hop != s.Nodes["hy2"].Hop {
					t.Fatal("hop dependency skipped before direct Hop applied this snapshot")
				}
				applied, err := os.ReadFile(p.Applied())
				if !rollback && !os.IsNotExist(err) {
					t.Fatal("fresh activation read or wrote a premature Applied snapshot")
				}
				if rollback && (err != nil || string(applied) != string(oldRaw)) {
					t.Fatal("activation changed Applied before readiness")
				}
			}
			e.RestoreActive = func(ctx context.Context, s *model.State, _ map[string]bool) error {
				return f.Start(ctx, s)
			}
			err := e.Apply(context.Background(), candidate, Options{})
			if (err != nil) != rollback {
				t.Fatalf("unexpected Apply result: %v", err)
			}
			wantStarts := 1
			if rollback {
				wantStarts = 2
			}
			if starts != wantStarts || e.ActivationOwnedBy(os.Getpid()) {
				t.Fatalf("activation lifecycle incomplete: starts=%d", starts)
			}
		})
	}
}
