package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPhaseTransitions(t *testing.T) {
	base := t.TempDir()
	roots := []string{filepath.Join(base, "data")}
	tx, err := Begin(filepath.Join(base, "tx"), roots, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tx.SetPhase(Verifying) == nil || tx.Journal.Phase != Prepared {
		t.Fatal("skipped switch")
	}
	if err = tx.SetPhase(Switching); err != nil {
		t.Fatal(err)
	}
	if tx.SetPhase(Metadata) == nil || tx.SetPhase(Verifying) == nil {
		t.Fatal("invalid switch")
	}
	for _, fn := range []func() error{tx.MarkActivating, func() error { return tx.SetPhase(Verifying) }, tx.StartRollback, tx.MarkActivating, tx.FailRollback, tx.StartRollback} {
		if err = fn(); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := Open(tx.Dir, roots)
	if err != nil || reopened.Journal.Phase != RollingBack || reopened.Journal.Activating {
		t.Fatal(err)
	}
	if err := tx.record("future", false); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(tx.Dir, roots); err == nil {
		t.Fatal("accepted unknown phase")
	}
}
func TestFailedPhasePersistence(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0600); err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Dir: f, Journal: Journal{Phase: Prepared}}
	if tx.MarkActivating() == nil || tx.Journal.Phase != Prepared || tx.Journal.Activating || tx.Journal.OwnerPID != 0 {
		t.Fatal("failed write changed gate")
	}
	tx.Journal.Phase = Metadata
	if tx.MarkActivating() == nil || tx.StartRollback() == nil {
		t.Fatal("metadata activated services")
	}
}
