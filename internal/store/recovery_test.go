package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCorruptSnapshotNeverMutatesLiveFiles(t *testing.T) {
	for _, damage := range []string{"missing", "changed", "symlink"} {
		t.Run(damage, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "managed")
			old := filepath.Join(root, "old")
			if err := Atomic(old, []byte("baseline"), 0600); err != nil {
				t.Fatal(err)
			}
			tx, err := Begin(filepath.Join(base, "journal"), []string{root}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			blob := filepath.Join(tx.Dir, tx.Journal.Entries[0].Blob)
			if damage == "changed" {
				if err := os.WriteFile(blob, []byte("corrupt!"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Remove(blob); err != nil {
					t.Fatal(err)
				}
				if damage == "symlink" {
					if err := os.Symlink(old, blob); err != nil {
						t.Skipf("symlink unavailable: %v", err)
					}
				}
			}
			added := filepath.Join(root, "candidate-only")
			for _, path := range []string{old, added} {
				if err := Atomic(path, []byte("live"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			opened, err := Open(tx.Dir, []string{root})
			if err != nil {
				t.Fatal(err)
			}
			if err := opened.Restore(); err == nil {
				t.Fatal("accepted damaged snapshot")
			}
			for _, path := range []string{old, added} {
				b, err := os.ReadFile(path)
				if err != nil || string(b) != "live" {
					t.Fatalf("mutated live file before validating snapshot: %s: %v", path, err)
				}
			}
		})
	}
}

func TestLegacyJournalStillRestores(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "managed")
	path := filepath.Join(root, "state")
	if err := Atomic(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	tx, err := Begin(filepath.Join(base, "journal"), []string{root}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx.Journal.Entries[0].SHA256 = ""
	if err := tx.save(); err != nil {
		t.Fatal(err)
	}
	if err := Atomic(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	tx, err = Open(tx.Dir, []string{root})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Restore(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "old" {
		t.Fatal("legacy recovery failed")
	}
}
