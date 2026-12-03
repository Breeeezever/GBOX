package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vpskit/internal/model"
)

const testPassword = "correct horse backup password"
const testAccount = "acme/account-0123456789abcdef0123456789abcdef.pem"

func put(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}
func fixture(t *testing.T) (model.Paths, map[string][]byte) {
	t.Helper()
	p := model.PathsAt(t.TempDir())
	s, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server = "203.0.113.10"
	s.Domain = "origin.example.com"
	s.Nodes["ws"].Host = "ws.example.com"
	state, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"state.json": state, "applied-state.json": bytes.Clone(state), "tls/fullchain.pem": []byte("certificate bytes"), "tls/privkey.pem": []byte("private key bytes"), testAccount: []byte("private ACME account key"), "site/index.html": []byte("<h1>preserved site</h1>"), "site/static/style.css": []byte("body { color: navy; }")}
	for name, data := range files {
		put(t, assetDestination(p, name), data)
	}
	put(t, filepath.Join(p.Etc, "cloudflare-token"), []byte("secret-cloudflare-token"))
	put(t, p.Config(), []byte("generated config must be excluded"))
	put(t, filepath.Join(p.Exports(), "links.txt"), []byte("private exports excluded"))
	return p, files
}

func compareFiles(t *testing.T, got, want map[string][]byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("file count: got %d want %d", len(got), len(want))
	}
	for name, data := range want {
		if !bytes.Equal(got[name], data) {
			t.Fatalf("asset mismatch: %s", name)
		}
	}
}

func TestEncryptedRoundTripAndAssetsOnlyRestore(t *testing.T) {
	p, want := fixture(t)
	destination := filepath.Join(t.TempDir(), "encrypted.vpskit")
	if err := Create(context.Background(), p, destination, testPassword, false); err != nil {
		t.Fatal(err)
	}
	encrypted, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private key bytes", "secret-cloudflare-token", "preserved site", "private ACME account key"} {
		if bytes.Contains(encrypted, []byte(secret)) {
			t.Fatal("plaintext asset appeared in encrypted archive")
		}
	}
	got, err := Read(context.Background(), destination, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	compareFiles(t, got, want)
	if _, ok := got["cloudflare-token"]; ok {
		t.Fatal("token included by default")
	}
	target := model.PathsAt(t.TempDir())
	delete(got, "state.json")
	delete(got, "applied-state.json")
	if err := RestoreAssets(target, got); err != nil {
		t.Fatal(err)
	}
	for name, data := range got {
		actual, err := os.ReadFile(assetDestination(target, name))
		if err != nil || !bytes.Equal(actual, data) {
			t.Fatalf("asset restore failed for %s: %v", name, err)
		}
	}
	for _, name := range []string{target.State(), target.Applied()} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("assets-only restore created state markers")
		}
	}
	if _, err := os.Stat(filepath.Join(target.Etc, filepath.FromSlash(testAccount))); err != nil {
		t.Fatal("hashed ACME account path was not preserved")
	}
	if err := RestoreAssets(target, got); err == nil {
		t.Fatal("existing assets were overwritten")
	}
	if runtime.GOOS != "windows" {
		for _, name := range []string{destination, target.Key(), filepath.Join(target.Etc, filepath.FromSlash(testAccount))} {
			info, err := os.Stat(name)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("unsafe secret file mode: %s", name)
			}
		}
	}
}

func TestIncludeTokenAndUnicodePassword(t *testing.T) {
	p, want := fixture(t)
	password := strings.Repeat("界", 12)
	destination := filepath.Join(t.TempDir(), "backup")
	if err := Create(context.Background(), p, destination, password, true); err != nil {
		t.Fatal(err)
	}
	files, err := Read(context.Background(), destination, password)
	if err != nil {
		t.Fatal(err)
	}
	want["cloudflare-token"] = []byte("secret-cloudflare-token")
	compareFiles(t, files, want)
	target := model.PathsAt(t.TempDir())
	if err := RestoreAssets(target, files); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(target.Etc, "cloudflare-token"))
	if err != nil || string(data) != "secret-cloudflare-token" {
		t.Fatal("explicit token was not preserved")
	}
}

func TestShortPasswordsRejected(t *testing.T) {
	p, _ := fixture(t)
	for _, password := range []string{"", "short", "12345678901", strings.Repeat("界", 11), string([]byte{0xff}) + "123456789012", strings.Repeat("a", 1025)} {
		dest := filepath.Join(t.TempDir(), "backup")
		if err := Create(context.Background(), p, dest, password, false); err == nil {
			t.Fatalf("invalid new backup password accepted (%d bytes)", len(password))
		}
		if _, err := os.Stat(dest); !os.IsNotExist(err) {
			t.Fatal("rejected password created a backup")
		}
	}
}

func TestSnapshotRefusesUncommittedState(t *testing.T) {
	for _, which := range []string{"different", "missing-applied", "missing-editable", "invalid-applied"} {
		t.Run(which, func(t *testing.T) {
			p, files := fixture(t)
			switch which {
			case "different":
				put(t, p.State(), append(bytes.Clone(files["state.json"]), '\n'))
			case "missing-applied":
				if err := os.Remove(p.Applied()); err != nil {
					t.Fatal(err)
				}
			case "missing-editable":
				if err := os.Remove(p.State()); err != nil {
					t.Fatal(err)
				}
			case "invalid-applied":
				put(t, p.Applied(), []byte("{}"))
				put(t, p.State(), []byte("{}"))
			}
			dest := filepath.Join(t.TempDir(), "backup")
			if err := Create(context.Background(), p, dest, testPassword, false); err == nil {
				t.Fatal("uncommitted snapshot accepted")
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatal("failed snapshot created output")
			}
		})
	}
}

func TestAuthenticationAndEnvelopeTampering(t *testing.T) {
	p, _ := fixture(t)
	dest := filepath.Join(t.TempDir(), "backup")
	if err := Create(context.Background(), p, dest, testPassword, false); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if files, err := Read(context.Background(), dest, "wrong password"); err == nil || files != nil {
		t.Fatal("wrong password accepted")
	}
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"magic", func(b []byte) []byte { b[0] ^= 1; return b }},
		{"version", func(b []byte) []byte { b[8]++; return b }},
		{"kdf-cost", func(b []byte) []byte { b[10] = 30; return b }},
		{"nonce-aad", func(b []byte) []byte { b[45] ^= 1; return b }},
		{"ciphertext", func(b []byte) []byte { b[headerSize+20] ^= 1; return b }},
		{"tag", func(b []byte) []byte { b[len(b)-1] ^= 1; return b }},
		{"length", func(b []byte) []byte { binary.BigEndian.PutUint64(b[57:65], ^uint64(0)); return b }},
		{"trailing", func(b []byte) []byte { return append(b, 0) }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"truncated-header", func(b []byte) []byte { return b[:12] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "damaged")
			put(t, name, tc.mutate(bytes.Clone(original)))
			if files, err := Read(context.Background(), name, testPassword); err == nil || files != nil {
				t.Fatal("tampered archive accepted")
			}
		})
	}
	if err := Create(context.Background(), p, dest, testPassword, false); err == nil {
		t.Fatal("existing backup overwritten")
	}
	after, _ := os.ReadFile(dest)
	if !bytes.Equal(original, after) {
		t.Fatal("existing backup changed")
	}
}

type tarEntry struct {
	name, body string
	kind       byte
	size       int64
}

func rawTar(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: kind, Mode: 0600, Format: tar.FormatPAX}
		if kind == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if e.size > 0 {
			h.Size = e.size
		}
		if kind == tar.TypeSymlink || kind == tar.TypeLink {
			h.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := io.WriteString(tw, e.body); err != nil {
				t.Fatal(err)
			}
			if int64(len(e.body)) != h.Size {
				return out.Bytes()
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestUnpackRejectsUnsafeArchive(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []tarEntry
	}{
		{"traversal", []tarEntry{{name: "site/../../escape"}}},
		{"absolute", []tarEntry{{name: "/etc/passwd"}}},
		{"backslash", []tarEntry{{name: staticBackslash()}}},
		{"unknown", []tarEntry{{name: "server.json"}}},
		{"unknown-account", []tarEntry{{name: "acme/account.pem"}}},
		{"symlink", []tarEntry{{name: "site/link", kind: tar.TypeSymlink}}},
		{"hardlink", []tarEntry{{name: "site/link", kind: tar.TypeLink}}},
		{"directory", []tarEntry{{name: "site", kind: tar.TypeDir}}},
		{"fifo", []tarEntry{{name: "site/fifo", kind: tar.TypeFifo}}},
		{"duplicate", []tarEntry{{name: "site/a", body: "1"}, {name: "site/a", body: "2"}}},
		{"case-alias", []tarEntry{{name: "site/A", body: "1"}, {name: "site/a", body: "2"}}},
		{"oversized-header", []tarEntry{{name: "site/huge", size: maxFileBytes + 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if files, err := unpack(context.Background(), rawTar(t, tc.entries...)); err == nil || files != nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
	if _, err := unpack(context.Background(), append(rawTar(t, tarEntry{name: "site/a", body: "a"}), []byte("hidden data")...)); err == nil {
		t.Fatal("data after tar end markers accepted")
	}
	if _, err := unpack(context.Background(), []byte("not a tar")); err == nil {
		t.Fatal("invalid tar accepted")
	}
}
func staticBackslash() string { return "site/..\\escape" }

func TestAuthenticatedInvalidArchiveRejected(t *testing.T) {
	plain := rawTar(t, tarEntry{name: "state.json", body: "{}"}, tarEntry{name: "state.json", body: "{}"})
	h := make([]byte, headerSize)
	copy(h, magic)
	h[8] = 1
	h[9] = 1
	h[10] = 17
	h[11] = 8
	h[12] = 1
	if _, err := rand.Read(h[13:57]); err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint64(h[57:65], uint64(len(plain)+16))
	key, err := derive(context.Background(), testPassword, h[13:45])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	gcm, err := newGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := gcm.Seal(nil, h[45:57], plain, h)
	name := filepath.Join(t.TempDir(), "bad-archive")
	put(t, name, append(h, encrypted...))
	if files, err := Read(context.Background(), name, testPassword); err == nil || files != nil {
		t.Fatal("authenticated duplicate manifest accepted")
	}
}

func TestCreateCancellationAndSizeLimits(t *testing.T) {
	p, _ := fixture(t)
	dest := filepath.Join(t.TempDir(), "backup")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Create(ctx, p, dest, testPassword, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
	huge := filepath.Join(p.Data, "site", "huge.bin")
	f, err := os.Create(huge)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxFileBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if err := Create(context.Background(), p, dest, testPassword, false); err == nil {
		t.Fatal("oversized source accepted")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("failed backup created output")
	}
}

func TestReadRejectsLinkedBackup(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	put(t, source, []byte("placeholder"))
	linked := filepath.Join(t.TempDir(), "hardlink")
	if err := os.Link(source, linked); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if _, _, err := openRegular(linked, 1024); err == nil {
		t.Fatal("hard linked input accepted")
	}
	if _, err := Read(context.Background(), linked, testPassword); err == nil {
		t.Fatal("hard linked backup accepted")
	}
}
