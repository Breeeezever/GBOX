package tests

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"vpskit/internal/app"
	"vpskit/internal/backup"
	"vpskit/internal/client"
	"vpskit/internal/model"
)

func TestBackupRestorePreservesAppliedCredentialsAndChangesServer(t *testing.T) {
	source := model.PathsAt(t.TempDir())
	s := fixture(t)
	state, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	put(t, source.State(), state)
	put(t, source.Applied(), state)
	createLoopbackCertificate(t, source, s.Domain)
	accountName := "acme/account-0123456789abcdef0123456789abcdef.pem"
	account := []byte("ephemeral-test-account")
	put(t, filepath.Join(source.Etc, filepath.FromSlash(accountName)), account)
	put(t, filepath.Join(source.Data, "site", "index.html"), []byte("restored-site"))
	put(t, filepath.Join(source.Etc, "cloudflare-token"), []byte("ephemeral-do-not-export-token"))
	archive := filepath.Join(t.TempDir(), "migration.vpskit")
	const password = "temporary-acceptance-passphrase"
	if err := backup.Create(context.Background(), source, archive, password, false); err != nil {
		t.Fatal(err)
	}
	files, err := backup.Read(context.Background(), archive, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["cloudflare-token"]; ok {
		t.Fatal("default backup contains Cloudflare token")
	}
	if !bytes.Equal(files["state.json"], state) || !bytes.Equal(files["applied-state.json"], state) {
		t.Fatal("archive did not preserve applied snapshots")
	}
	if !bytes.Equal(files[accountName], account) {
		t.Fatal("archive lost ACME account")
	}
	restored := model.Clone(s)
	restored.Server = "198.51.100.20"
	delete(files, "state.json")
	delete(files, "applied-state.json")
	target := model.PathsAt(t.TempDir())
	engine := &app.Engine{Paths: target, Services: &memoryServices{}, Check: func(context.Context, string, string) error { return nil }}
	if err := engine.Apply(context.Background(), restored, app.Options{Prepare: func(context.Context) error { return backup.RestoreAssets(target, files) }}); err != nil {
		t.Fatalf("main-style assets-only restore inside fresh Engine transaction: %v", err)
	}
	loaded, err := model.Load(target.Applied())
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server != restored.Server || !reflect.DeepEqual(loaded.Nodes, s.Nodes) {
		t.Fatal("restore lost credentials or failed to change server")
	}
	if string(disk(t, filepath.Join(target.Data, "site", "index.html"))) != "restored-site" {
		t.Fatal("site did not survive migration")
	}
	expected, err := client.Render(restored)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range expected {
		if !bytes.Equal(disk(t, filepath.Join(target.Exports(), name)), want) {
			t.Errorf("restored export %s is inconsistent with committed state", name)
		}
	}
	if err := backup.RestoreAssets(target, files); err == nil {
		t.Error("restore overwrote initialized deployment")
	}
	damaged := disk(t, archive)
	damaged[len(damaged)-1] ^= 1
	corrupted := filepath.Join(t.TempDir(), "tampered.vpskit")
	put(t, corrupted, damaged)
	if _, err := backup.Read(context.Background(), corrupted, password); err == nil {
		t.Error("tampered backup authenticated successfully")
	}
}

func TestBackupRejectsUncommittedState(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	s := fixture(t)
	applied, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	put(t, p.Applied(), applied)
	s.Nodes["reality"].Port = 4443
	edited, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	put(t, p.State(), edited)
	archive := filepath.Join(t.TempDir(), "should-not-exist.vpskit")
	if err := backup.Create(context.Background(), p, archive, "temporary-passphrase", false); err == nil {
		t.Error("backup accepted unapplied state")
	}
	if _, err := os.Stat(archive); !os.IsNotExist(err) {
		t.Error("rejected backup left an archive")
	}
}

func TestRestoreRejectsUnsafeAssetPathsBeforeWriting(t *testing.T) {
	for _, name := range []string{"../escape", "site/../../escape", "/etc/passwd", "site/a/../b.txt", "site/a.txt:stream", "site/CON.txt"} {
		t.Run(name, func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			if err := backup.RestoreAssets(p, map[string][]byte{name: []byte("payload")}); err == nil {
				t.Errorf("restore accepted %q", name)
			}
			if _, err := os.Stat(p.Etc); !os.IsNotExist(err) {
				t.Error("invalid archive created target assets")
			}
		})
	}
}
