package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDurableRestoreAndRejectRecoveryOutsideAllowlist(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "managed")
	path := filepath.Join(root, "key")
	if e := Atomic(path, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	tx, e := Begin(filepath.Join(base, "journal"), []string{root}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = Atomic(path, []byte("new"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = Atomic(filepath.Join(root, "added"), []byte("new"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(tx.Dir, []string{filepath.Join(base, "other")}); e == nil {
		t.Fatal("accepted invalid allowlist")
	}
	tx, e = Open(tx.Dir, []string{root})
	if e != nil {
		t.Fatal(e)
	}
	if e = tx.Restore(); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "old" {
		t.Fatal("not restored")
	}
	if _, e = os.Stat(filepath.Join(root, "added")); !os.IsNotExist(e) {
		t.Fatal("added file survived rollback")
	}
}
func TestRejectUnsafeTransactionRoot(t *testing.T) {
	if _, e := Begin(filepath.Join(t.TempDir(), "j"), []string{string(filepath.Separator)}, nil, nil); e == nil {
		t.Fatal("accepted filesystem root")
	}
}
func TestPublishedJournalIncludesAppliedOverride(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "managed")
	path := filepath.Join(root, "state.json")
	if e := Atomic(path, []byte("edited"), 0600); e != nil {
		t.Fatal(e)
	}
	tx, e := BeginWithOverrides(filepath.Join(base, "journal"), []string{root}, nil, nil, map[string]SavedFile{path: {Data: []byte("applied"), Mode: 0600}})
	if e != nil {
		t.Fatal(e)
	}
	recovered, e := Open(tx.Dir, []string{root})
	if e != nil {
		t.Fatal(e)
	}
	if e = recovered.Restore(); e != nil {
		t.Fatal(e)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "applied" {
		t.Fatal("published journal contains editable candidate")
	}
	if e = tx.Override(filepath.Join(base, "outside"), []byte("secret"), 0600); e == nil {
		t.Fatal("outside override accepted")
	}
}
