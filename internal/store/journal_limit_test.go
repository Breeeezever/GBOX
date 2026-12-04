package store

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJournalWriterCannotExceedRecoveryReaderLimit(t *testing.T) {
	root := filepath.Join(t.TempDir(), "site")
	tx := &Transaction{Dir: t.TempDir(), Journal: Journal{Version: 1, Roots: []string{root}}}
	if err := tx.save(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(tx.Dir, "journal.json")
	previous, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Many small static assets can produce a large journal without hitting the
	// snapshot byte limit. Build their metadata without creating 20,000 files.
	for i := 0; i < 20000; i++ {
		tx.Journal.Entries = append(tx.Journal.Entries, Entry{
			Path: filepath.Join(root, fmt.Sprintf("asset-%05d-%s.html", i, strings.Repeat("x", 40))),
			Blob: fmt.Sprintf("%d.bin", i), Mode: 0600, SHA256: strings.Repeat("a", 64),
		})
	}
	if err := tx.save(); err == nil {
		_, readErr := Open(tx.Dir, []string{root})
		t.Fatalf("published oversized recovery journal; reopen result: %v", readErr)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, previous) {
		t.Fatal("failed journal update damaged the previous recovery metadata", err)
	}
}
