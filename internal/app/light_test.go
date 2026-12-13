package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"vpskit/internal/model"
	"vpskit/internal/store"
)

func lightFixture(t *testing.T) (*Engine, *model.State) {
	p, s := fixture(t)
	s.Subscription, _ = model.NewSubscription()
	s.Subscription.Port = 18443
	if err := model.Validate(s); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Paths: p}
	raw, _ := model.Encode(s)
	for _, path := range e.statePaths() {
		put(t, path, raw)
	}
	// A full snapshot would reject this oversized file; do not read the core.
	put(t, p.Core(), []byte("test"))
	if err := os.Truncate(p.Core(), (256<<20)+1); err != nil {
		t.Fatal(err)
	}
	return e, s
}
func TestLightChangesNeverTouchServices(t *testing.T) {
	e, s := lightFixture(t)
	ctx := context.Background()
	checks := 0
	e.Check = func(_ context.Context, core, path string) error {
		checks++
		if core != e.Paths.Core() {
			t.Fatal(core)
		}
		b, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(b, []byte("new-label")) {
			t.Fatal("wrong client candidate")
		}
		return nil
	}
	for i := 0; i < 3; i++ {
		next := model.Clone(s)
		switch i {
		case 0:
			next.Subscription.IntervalHours = 12
		case 1:
			next.Subscription, _ = model.NewSubscription()
			next.Subscription.Port = 18443
		case 2:
			next.Nodes["reality"].Name = "new-label"
		}
		if err := e.ApplyLight(ctx, s, next); err != nil {
			t.Fatal(err)
		}
		for _, path := range e.statePaths() {
			got, err := model.Load(path)
			if err != nil || !reflect.DeepEqual(got, next) {
				t.Fatal("state mismatch", err)
			}
		}
		if i < 2 && checks != 0 {
			t.Fatal("metadata-only edit checked core")
		}
		s = next
	}
	if checks != 1 {
		t.Fatal(checks)
	}
	next := model.Clone(s)
	next.Nodes["ws"].Port++
	if e.ApplyLight(ctx, s, next) == nil {
		t.Fatal("listener change accepted")
	}
	next = model.Clone(s)
	next.Subscription.IntervalHours = 24
	put(t, e.Paths.State(), []byte("draft"))
	if e.ApplyLight(ctx, s, next) == nil {
		t.Fatal("draft overwritten")
	}
}
func TestLightCrashAndCheckFailure(t *testing.T) {
	e, s := lightFixture(t)
	ctx := context.Background()
	next := model.Clone(s)
	next.Nodes["reality"].Name = "rejected"
	path := filepath.Join(e.Paths.Exports(), "sing-box.json")
	put(t, path, []byte("baseline"))
	e.Check = func(context.Context, string, string) error { return errors.New("rejected") }
	if e.ApplyLight(ctx, s, next) == nil {
		t.Fatal("bad export accepted")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "baseline" {
		t.Fatal("export replaced")
	}
	for _, recover := range []func(context.Context) error{e.Recover, e.RecoverBoot} {
		tx, err := store.Begin(e.JournalDir(), e.statePaths(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = tx.SetPhase(store.Metadata); err != nil {
			t.Fatal(err)
		}
		put(t, e.Paths.State(), []byte("incomplete"))
		e.Reload = func(context.Context) error { t.Fatal("service manager called"); return nil }
		if err = recover(ctx); err != nil {
			t.Fatal(err)
		}
		if got, err := model.Load(e.Paths.State()); err != nil || !reflect.DeepEqual(got, s) {
			t.Fatal("incomplete rollback", err)
		}
	}
}
