package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicCopyBoundedAndUnchangedRestore(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "input")
	dst := filepath.Join(base, "managed", "core")
	if err := os.WriteFile(src, []byte("some data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicCopy(dst, src, 0755, 9); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{src, base, src + ".missing"} {
		if AtomicCopy(dst, bad, 0755, 8) == nil {
			t.Fatal("accepted invalid input")
		}
	}
	tx, err := Begin(filepath.Join(base, "journal"), []string{dst}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Restore(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(dst)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("unchanged destination replaced", err)
	}
	if err = Atomic(dst, []byte("different"), 0755); err != nil {
		t.Fatal(err)
	}
	if err = tx.Restore(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "some data" {
		t.Fatal("restore failed", err)
	}
	if leftovers, err := os.ReadDir(filepath.Dir(dst)); err != nil || len(leftovers) != 1 {
		t.Fatal("temporary copy leaked", err)
	}
}
