package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/store"
)

type fakeServices struct {
	stops, starts int
	fail          string
}

func (f *fakeServices) Status(context.Context) (map[string]bool, error) {
	return map[string]bool{"vpskit-core": true, "vpskit-web": true}, nil
}
func (f *fakeServices) Stop(context.Context) error { f.stops++; return nil }
func (f *fakeServices) Start(context.Context, *model.State) error {
	f.starts++
	if f.fail == "start" && f.starts == 1 {
		return errors.New("start failed")
	}
	return nil
}
func (f *fakeServices) Healthy(context.Context, *model.State) error {
	if f.fail == "healthy" && f.starts == 1 || f.fail == "persistent-health" {
		return errors.New("health failed")
	}
	return nil
}
func (f *fakeServices) Hop(context.Context, *model.State) error {
	if f.fail == "hop" {
		f.fail = ""
		return errors.New("nft failed")
	}
	return nil
}
func (f *fakeServices) ClearHop(context.Context) error { return nil }
func (f *fakeServices) Enable(context.Context, *model.State) error {
	if f.fail == "enable" {
		return errors.New("enable failed")
	}
	return nil
}
func fixture(t *testing.T) (model.Paths, *model.State) {
	t.Helper()
	p := model.PathsAt(t.TempDir())
	s, e := model.New()
	if e != nil {
		t.Fatal(e)
	}
	s.Server = "192.0.2.1"
	s.Domain = "node.example.com"
	s.Nodes["ws"].Host = "ws.example.com"
	s.CertificateMode = "files"
	if e = model.Validate(s); e != nil {
		t.Fatal(e)
	}
	return p, s
}
func put(t *testing.T, path string, b []byte) {
	t.Helper()
	if e := store.Atomic(path, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func TestCorruptRecoveryDoesNotStopRunningServices(t *testing.T) {
	p, _ := fixture(t)
	put(t, p.State(), []byte("old"))
	f := &fakeServices{}
	e := &Engine{Paths: p, Services: f}
	tx, err := store.Begin(e.JournalDir(), e.roots(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(tx.Dir, tx.Journal.Entries[0].Blob)); err != nil {
		t.Fatal(err)
	}
	if err := e.Recover(context.Background()); err == nil {
		t.Fatal("accepted missing snapshot")
	}
	if f.stops != 0 || f.starts != 0 {
		t.Fatal("recovery disrupted services without a usable snapshot")
	}
	if _, err := os.Stat(e.JournalDir()); err != nil {
		t.Fatal("lost recovery evidence")
	}
}
func TestFailedApplyRestoresEditedStateCoreCertAndExports(t *testing.T) {
	for _, phase := range []string{"check", "start", "healthy", "hop", "enable"} {
		t.Run(phase, func(t *testing.T) {
			p, old := fixture(t)
			b, _ := model.Encode(old)
			put(t, p.State(), b)
			put(t, p.Applied(), b)
			c, _ := core.Render(old, p)
			put(t, p.Config(), c)
			put(t, p.Core(), []byte("old core"))
			put(t, p.Cert(), []byte("old cert"))
			put(t, filepath.Join(p.Exports(), "links.txt"), []byte("old link"))
			changed := model.Clone(old)
			changed.Nodes["reality"].Port = 4443
			candidate, _ := model.Encode(changed)
			put(t, p.State(), candidate)
			f := &fakeServices{fail: phase}
			engine := &Engine{Paths: p, Services: f, Check: func(context.Context, string, string) error {
				if phase == "check" {
					return errors.New("invalid core config")
				}
				return nil
			}}
			e := engine.Apply(context.Background(), changed, Options{Prepare: func(context.Context) error {
				put(t, p.Core(), []byte("new core"))
				put(t, p.Cert(), []byte("new cert"))
				put(t, filepath.Join(p.Etc, "new-file"), []byte("new"))
				return nil
			}})
			if e == nil {
				t.Fatal("wanted failure")
			}
			for path, want := range map[string][]byte{p.State(): b, p.Applied(): b, p.Config(): c, p.Core(): []byte("old core"), p.Cert(): []byte("old cert"), filepath.Join(p.Exports(), "links.txt"): []byte("old link")} {
				got, er := os.ReadFile(path)
				if er != nil || string(got) != string(want) {
					t.Errorf("not restored %s: %v", path, er)
				}
			}
			if _, er := os.Stat(filepath.Join(p.Etc, "new-file")); !errors.Is(er, os.ErrNotExist) {
				t.Fatal("new file leaked")
			}
			if phase == "check" && f.stops != 0 {
				t.Fatal("invalid candidate disrupted services")
			}
			if _, er := os.Stat(engine.JournalDir()); !errors.Is(er, os.ErrNotExist) {
				t.Fatal("successful rollback left journal")
			}
		})
	}
}
func TestCommitAndCrashRecovery(t *testing.T) {
	p, s := fixture(t)
	f := &fakeServices{}
	e := &Engine{Paths: p, Services: f, Check: func(context.Context, string, string) error { return nil }}
	if er := e.Apply(context.Background(), s, Options{}); er != nil {
		t.Fatal(er)
	}
	success, _ := os.ReadFile(p.Applied())
	if b, _ := os.ReadFile(p.State()); string(b) != string(success) {
		t.Fatal("state differs from committed snapshot")
	}
	j, er := store.Begin(e.JournalDir(), e.roots(), map[string]bool{"vpskit-core": true}, nil)
	if er != nil {
		t.Fatal(er)
	}
	_ = j
	put(t, p.State(), []byte("damaged"))
	put(t, p.Config(), []byte("partial"))
	if er = e.Recover(context.Background()); er != nil {
		t.Fatal(er)
	}
	if b, _ := os.ReadFile(p.State()); string(b) != string(success) {
		t.Fatal("crash state not recovered")
	}
}
func TestFreshFailureLeavesNoCommittedState(t *testing.T) {
	p, s := fixture(t)
	e := &Engine{Paths: p, Services: &fakeServices{fail: "start"}, Check: func(context.Context, string, string) error { return nil }}
	if er := e.Apply(context.Background(), s, Options{}); er == nil {
		t.Fatal("wanted failure")
	}
	for _, path := range []string{p.State(), p.Applied(), p.Config()} {
		if _, er := os.Stat(path); !errors.Is(er, os.ErrNotExist) {
			t.Fatalf("fresh failed install left %s", path)
		}
	}
}
func TestNoCheckpointRefusesUnsafeInPlaceMigration(t *testing.T) {
	p, s := fixture(t)
	b, _ := model.Encode(s)
	put(t, p.State(), b)
	e := &Engine{Paths: p, Services: &fakeServices{}}
	if er := e.Apply(context.Background(), s, Options{}); er == nil {
		t.Fatal("must refuse state without applied snapshot")
	}
}
func TestBootRecoveryNeverStartsOrderedServices(t *testing.T) {
	p, s := fixture(t)
	saved, _ := model.Encode(s)
	put(t, p.State(), saved)
	put(t, p.Applied(), saved)
	f := &fakeServices{}
	reload, enabled := false, false
	e := &Engine{Paths: p, Services: f, Reload: func(context.Context) error { reload = true; return nil }, RestoreEnabled: func(context.Context, map[string]bool) error { enabled = true; return nil }}
	if _, er := store.Begin(e.JournalDir(), e.roots(), map[string]bool{"vpskit-core": true}, map[string]bool{"vpskit-core": true}); er != nil {
		t.Fatal(er)
	}
	put(t, p.State(), []byte("interrupted"))
	if er := e.RecoverBoot(context.Background()); er != nil {
		t.Fatal(er)
	}
	if f.starts != 0 || f.stops != 0 || !reload || !enabled {
		t.Fatal("boot recovery must restore files without service job cycles")
	}
	got, _ := os.ReadFile(p.State())
	if string(got) != string(saved) {
		t.Fatal("boot recovery did not restore state")
	}
}
