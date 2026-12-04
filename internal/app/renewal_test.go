package app

import (
	"context"
	"errors"
	"os"
	"testing"

	"vpskit/internal/model"
)

// Renewal reapplies the committed configuration to refresh its certificates.
// Independently edited state.json must survive both success and rollback.
func TestRenewalApplyPreservesPendingEdits(t *testing.T) {
	for _, phase := range []string{"success", "healthy"} {
		t.Run(phase, func(t *testing.T) {
			p, applied := fixture(t)
			body, _ := model.Encode(applied)
			put(t, p.Applied(), body)
			pending := model.Clone(applied)
			pending.Nodes["reality"].Port = 4443
			edit, _ := model.Encode(pending)
			put(t, p.State(), edit)
			engine := &Engine{Paths: p, Services: &fakeServices{fail: phase}, Check: func(context.Context, string, string) error { return nil }}
			err := engine.Apply(context.Background(), applied, Options{PreserveEditable: true})
			if (err != nil) != (phase == "healthy") {
				t.Fatalf("unexpected apply result: %v", err)
			}
			if got, err := os.ReadFile(p.State()); err != nil || string(got) != string(edit) {
				t.Fatal("certificate renewal discarded pending user edits", err)
			}
			if got, err := os.ReadFile(p.Applied()); err != nil || string(got) != string(body) {
				t.Fatal("certificate renewal changed committed configuration", err)
			}
		})
	}
}

func TestRenewalBootRecoveryPreservesIncompleteEdit(t *testing.T) {
	p, applied := fixture(t)
	body, _ := model.Encode(applied)
	put(t, p.Applied(), body)
	edit := []byte("{\"nodes\":") // An editor may have left an unfinished draft.
	put(t, p.State(), edit)
	put(t, p.Cert(), []byte("previous certificate"))
	crash := errors.New("simulated interruption")
	services := &fakeServices{}
	engine := &Engine{Paths: p, Services: services, Check: func(context.Context, string, string) error { panic(crash) }}
	func() {
		defer func() {
			if got := recover(); got != crash {
				t.Fatalf("unexpected interruption: %v", got)
			}
		}()
		_ = engine.Apply(context.Background(), applied, Options{PreserveEditable: true, Prepare: func(context.Context) error {
			put(t, p.Cert(), []byte("replacement certificate"))
			return nil
		}})
	}()
	if err := engine.RecoverBoot(context.Background()); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{p.State(): edit, p.Applied(): body, p.Cert(): []byte("previous certificate")} {
		if got, err := os.ReadFile(path); err != nil || string(got) != string(want) {
			t.Fatalf("renewal recovery lost %s: %v", path, err)
		}
	}
	if services.starts != 0 || services.stops != 0 {
		t.Fatal("boot recovery started or stopped services")
	}
}

func TestMaintenanceCannotChangeCommittedConfiguration(t *testing.T) {
	p, applied := fixture(t)
	body, _ := model.Encode(applied)
	put(t, p.Applied(), body)
	put(t, p.State(), body)
	candidate := model.Clone(applied)
	candidate.Nodes["reality"].Port = 4443
	prepared := false
	services := &fakeServices{}
	engine := &Engine{Paths: p, Services: services}
	err := engine.Apply(context.Background(), candidate, Options{PreserveEditable: true, Prepare: func(context.Context) error {
		prepared = true
		return nil
	}})
	if err == nil || prepared || services.starts != 0 || services.stops != 0 {
		t.Fatal("maintenance accepted a deployment change or performed side effects", err)
	}
	if _, err := os.Stat(engine.JournalDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected maintenance created a recovery journal", err)
	}
}
