package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpskit/internal/model"
)

func TestRestoreRejectsUnsafeMapsBeforeWriting(t *testing.T) {
	for _, name := range []string{"../escape", "/absolute", "site/../escape", "site/..\\escape", "site/a//b", "site/a/./b", "site/a.", "site/a ", "site/CON.txt", "site/aux", "site/a:b", "site/a\nb", "site/x?y", "site/" + strings.Repeat("a", 241), "site/" + strings.Repeat("a/", 16) + "b", "site/index.html/..", "core", "exports/links.txt", "acme/account.pem", "acme/../cloudflare-token"} {
		t.Run(strings.ReplaceAll(name, "/", "_"), func(t *testing.T) {
			root := t.TempDir()
			p := model.PathsAt(root)
			files := map[string][]byte{name: []byte("bad"), testAccount: []byte("must not be written")}
			if err := RestoreAssets(p, files); err == nil {
				t.Fatalf("unsafe path accepted: %q", name)
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				t.Fatal("invalid map mutated fresh destination")
			}
		})
	}
	for _, files := range []map[string][]byte{
		{"site/a": []byte("a"), "site/A": []byte("alias")},
		{"site/a": []byte("a"), "site/a/b": []byte("directory conflict")},
		{"tls/fullchain.pem": []byte("unpaired")},
		{"state.json": []byte("{}")},
		{"state.json": []byte("{}"), "applied-state.json": []byte("[]")},
	} {
		if err := RestoreAssets(model.PathsAt(t.TempDir()), files); err == nil {
			t.Fatal("unsafe/incomplete asset set accepted")
		}
	}
}

func TestRestoreFreshMarkersAndNoOverwrite(t *testing.T) {
	for _, name := range []string{"state.json", "applied-state.json", "server.json", "running-state.json"} {
		t.Run(name, func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			put(t, filepath.Join(p.Etc, name), []byte("existing"))
			if err := RestoreAssets(p, map[string][]byte{testAccount: []byte("new")}); err == nil {
				t.Fatal("existing installation accepted")
			}
			got, _ := os.ReadFile(filepath.Join(p.Etc, name))
			if string(got) != "existing" {
				t.Fatal("existing marker changed")
			}
			if _, err := os.Stat(filepath.Join(p.Etc, filepath.FromSlash(testAccount))); !os.IsNotExist(err) {
				t.Fatal("fresh check occurred after writes")
			}
		})
	}
	p := model.PathsAt(t.TempDir())
	put(t, filepath.Join(p.Data, "site/index.html"), []byte("existing site"))
	files := map[string][]byte{testAccount: []byte("new account"), "site/index.html": []byte("replacement")}
	if err := RestoreAssets(p, files); err == nil {
		t.Fatal("existing site overwritten")
	}
	if _, err := os.Stat(filepath.Join(p.Etc, filepath.FromSlash(testAccount))); !os.IsNotExist(err) {
		t.Fatal("preflight conflict left partial writes")
	}
	got, _ := os.ReadFile(filepath.Join(p.Data, "site/index.html"))
	if string(got) != "existing site" {
		t.Fatal("existing site changed")
	}
}

func TestRestoreEmptyMapAndFullSnapshot(t *testing.T) {
	root := t.TempDir()
	p := model.PathsAt(root)
	if err := RestoreAssets(p, nil); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatal("empty restore created directories")
	}
	_, files := fixture(t)
	before := bytes.Clone(files["state.json"])
	if err := RestoreAssets(p, files); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		got, err := os.ReadFile(assetDestination(p, name))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("full restore failed for %s: %v", name, err)
		}
	}
	if !bytes.Equal(before, files["state.json"]) {
		t.Fatal("restore modified its input")
	}
	if err := RestoreAssets(p, map[string][]byte{}); err == nil {
		t.Fatal("nonfresh installation accepted even for empty map")
	}
}

func TestMapBounds(t *testing.T) {
	overFile := map[string][]byte{"site/huge": make([]byte, maxFileBytes+1)}
	if err := validateFiles(overFile, false); err == nil {
		t.Fatal("file size bound missing")
	}
	shared := make([]byte, maxFileBytes)
	overTotal := map[string][]byte{}
	for i := 0; i < 9; i++ {
		overTotal["site/"+string(rune('a'+i))] = shared
	}
	if err := validateFiles(overTotal, false); err == nil {
		t.Fatal("total size bound missing")
	}
	many := map[string][]byte{}
	for i := 0; i < maxFiles+1; i++ {
		many["site/"+string(rune(0x1000+i))] = nil
	}
	if err := validateFiles(many, false); err == nil {
		t.Fatal("file count bound missing")
	}
	b := limitedBuffer{limit: 4}
	if _, err := b.Write([]byte("12345")); err == nil || b.Len() != 0 {
		t.Fatal("archive buffer exceeded its bound")
	}
}

func TestSourceHardlinksRejected(t *testing.T) {
	p, _ := fixture(t)
	external := filepath.Join(t.TempDir(), "external")
	put(t, external, []byte("linked secret"))
	link := filepath.Join(p.Data, "site", "linked")
	if err := os.Link(external, link); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if err := Create(context.Background(), p, filepath.Join(t.TempDir(), "backup"), testPassword, false); err == nil {
		t.Fatal("hard linked site input accepted")
	}
}

func TestSourceAndRestoreSymlinksRejected(t *testing.T) {
	t.Run("source-site", func(t *testing.T) {
		p, _ := fixture(t)
		outside := filepath.Join(t.TempDir(), "secret")
		put(t, outside, []byte("outside"))
		if err := os.Symlink(outside, filepath.Join(p.Data, "site", "link")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := Create(context.Background(), p, filepath.Join(t.TempDir(), "backup"), testPassword, false); err == nil {
			t.Fatal("source symlink followed")
		}
	})
	t.Run("restore-parent", func(t *testing.T) {
		p := model.PathsAt(t.TempDir())
		if err := os.MkdirAll(p.Data, 0700); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(p.Data, "site")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := RestoreAssets(p, map[string][]byte{"site/index.html": []byte("escape")}); err == nil {
			t.Fatal("restore symlink parent followed")
		}
		entries, _ := os.ReadDir(outside)
		if len(entries) != 0 {
			t.Fatal("restore escaped data root")
		}
	})
	t.Run("restore-target", func(t *testing.T) {
		p := model.PathsAt(t.TempDir())
		if err := os.MkdirAll(filepath.Join(p.Data, "site"), 0700); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "target")
		put(t, outside, []byte("original"))
		if err := os.Symlink(outside, filepath.Join(p.Data, "site/index.html")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := RestoreAssets(p, map[string][]byte{"site/index.html": []byte("overwrite")}); err == nil {
			t.Fatal("restore symlink target accepted")
		}
		got, _ := os.ReadFile(outside)
		if string(got) != "original" {
			t.Fatal("linked target changed")
		}
	})
}

func TestNoStateOrStatePairRequiredForRead(t *testing.T) {
	if err := validateFiles(map[string][]byte{"site/index.html": []byte("asset")}, true); err == nil {
		t.Fatal("Read accepted missing applied snapshot")
	}
	if err := validateFiles(map[string][]byte{"site/index.html": []byte("asset")}, false); err != nil {
		t.Fatal("assets-only map rejected")
	}
}

func TestRestoreRollsBackAssetsOnFilesystemConflict(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	// The parent is a regular file. Preflight cannot mistake it for a directory;
	// no prior asset may be retained when restoration fails.
	put(t, filepath.Join(p.Data, "site"), []byte("existing parent file"))
	files := map[string][]byte{testAccount: []byte("account"), "site/index.html": []byte("site")}
	if err := RestoreAssets(p, files); err == nil {
		t.Fatal("non-directory asset parent accepted")
	}
	if _, err := os.Stat(filepath.Join(p.Etc, filepath.FromSlash(testAccount))); !os.IsNotExist(err) {
		t.Fatal("failed restoration left account asset")
	}
	got, _ := os.ReadFile(filepath.Join(p.Data, "site"))
	if string(got) != "existing parent file" {
		t.Fatal("existing parent changed")
	}
}

func TestCanceledReadAndKDFWait(t *testing.T) {
	source := filepath.Join(t.TempDir(), "placeholder")
	put(t, source, make([]byte, headerSize))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Read(ctx, source, testPassword); !errors.Is(err, context.Canceled) {
		t.Fatalf("Read lost cancellation: %v", err)
	}
	kdfSlot <- struct{}{}
	_, err := derive(ctx, testPassword, make([]byte, 32))
	<-kdfSlot
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("key derivation wait lost cancellation: %v", err)
	}
}
