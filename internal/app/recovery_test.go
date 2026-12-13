package app

import (
	"context"
	"errors"
	"os"
	"testing"

	"vpskit/internal/model"
	"vpskit/internal/store"
)

func TestRecoveryHealthFailurePersistsUntilSuccessfulRetry(t *testing.T) {
	p, s := fixture(t)
	raw, _ := model.Encode(s)
	put(t, p.Applied(), raw)
	put(t, p.State(), raw)
	f := &fakeServices{fail: "persistent-health"}
	e := Engine{Paths: p, Services: f, Check: func(context.Context, string, string) error { return nil }}
	s.Nodes["reality"].Port = 4443
	if err := e.Apply(context.Background(), s, Options{}); err == nil {
		t.Fatal("accepted unhealthy candidate")
	}
	tx, err := store.Open(e.JournalDir(), e.roots())
	if err != nil {
		t.Fatal(err)
	}
	if tx.Journal.Phase != store.RecoveryFailed || tx.Journal.Activating || tx.Journal.OwnerPID != 0 {
		t.Fatal("missing failed recovery marker")
	}
	if err = e.Recover(context.Background()); err == nil {
		t.Fatal("accepted unhealthy rollback")
	}
	f.fail = ""
	if err = e.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(e.JournalDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful retry left transaction")
	}
}
func TestRecoveryPhaseControlsDisruption(t *testing.T) {
	for _, phase := range []store.Phase{store.Prepared, store.Switching, store.Verifying, store.RollingBack, ""} {
		t.Run("phase-"+string(phase), func(t *testing.T) {
			p, s := fixture(t)
			raw, _ := model.Encode(s)
			put(t, p.Applied(), raw)
			put(t, p.State(), raw)
			f := &fakeServices{}
			e := Engine{Paths: p, Services: f}
			tx, err := store.Begin(e.JournalDir(), e.roots(), map[string]bool{"vpskit-core": true}, nil)
			if err != nil {
				t.Fatal(err)
			}
			// Seed the on-disk phase of a crashed process, including a pre-phase journal.
			tx.Journal.Phase = phase
			if err = tx.ClearActivating(); err != nil {
				t.Fatal(err)
			}
			put(t, p.State(), []byte("interrupted"))
			if err = e.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			if (f.stops == 0) != (phase == store.Prepared) || (f.starts == 0) != (phase == store.Prepared) {
				t.Fatal(f.stops, f.starts)
			}
			if data, err := os.ReadFile(p.State()); err != nil || string(data) != string(raw) {
				t.Fatal("files not restored")
			}
		})
	}
}
