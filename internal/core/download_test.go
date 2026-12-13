package core

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const releaseAPI = apiRoot + SingBox + "/releases/tags/v"
const fixtureVersion = "1.14.7"
const fixtureRoot = "sing-box-1.14.7-linux-amd64-musl"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type archiveEntry struct {
	name, body string
	kind       byte
	link       string
}

func tarBytes(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: kind, Mode: 0755, Linkname: e.link}
		if kind == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := io.WriteString(tw, e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipBytes(t *testing.T, plain []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func fixtureArchive(t *testing.T, entries ...archiveEntry) []byte {
	return gzipBytes(t, tarBytes(t, entries))
}
func goodArchive(t *testing.T) []byte {
	return fixtureArchive(t, archiveEntry{fixtureRoot + "/", "", tar.TypeDir, ""}, archiveEntry{fixtureRoot + "/sing-box", "ELF-fixture-binary", 0, ""}, archiveEntry{fixtureRoot + "/LICENSE", "license", 0, ""})
}

func mockDownload(t *testing.T, archive []byte, mutate func(map[string]any)) (Downloader, *int) {
	t.Helper()
	sum := sha256.Sum256(archive)
	asset := map[string]any{"name": fixtureRoot + ".tar.gz", "browser_download_url": "https://github.com/SagerNet/sing-box/releases/download/v" + fixtureVersion + "/" + fixtureRoot + ".tar.gz", "digest": "sha256:" + hex.EncodeToString(sum[:]), "size": len(archive)}
	metadata := map[string]any{"tag_name": "v" + fixtureVersion, "draft": false, "prerelease": false, "assets": []any{asset}}
	if mutate != nil {
		mutate(metadata)
	}
	meta, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	calls := new(int)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		*calls++
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		if req.Header.Get("User-Agent") == "" {
			t.Error("missing user agent")
		}
		body := archive
		switch req.URL.String() {
		case releaseAPI + fixtureVersion:
			body = meta
		case "https://github.com/SagerNet/sing-box/releases/download/v" + fixtureVersion + "/" + fixtureRoot + ".tar.gz":
		default:
			t.Errorf("unexpected request %s", req.URL)
			return nil, errors.New("unexpected URL")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), ContentLength: -1, Request: req}, nil
	})}
	return Downloader{Client: client}, calls
}

func runFixture(t *testing.T, d Downloader, dest string, limits downloadLimits) error {
	t.Helper()
	return d.download(context.Background(), fixtureVersion, dest, "amd64", limits)
}

func TestDownloadCandidate(t *testing.T) {
	for _, withoutMusl := range []bool{false, true} {
		t.Run(map[bool]string{false: "musl-root", true: "platform-root"}[withoutMusl], func(t *testing.T) {
			archive := goodArchive(t)
			if withoutMusl {
				archive = fixtureArchive(t, archiveEntry{strings.TrimSuffix(fixtureRoot, "-musl") + "/sing-box", "ELF-fixture-binary", 0, ""})
			}
			d, calls := mockDownload(t, archive, nil)
			dest := filepath.Join(t.TempDir(), "candidate")
			if err := runFixture(t, d, dest, releaseLimits); err != nil {
				t.Fatal(err)
			}
			actual, err := os.ReadFile(dest)
			if err != nil {
				t.Fatal(err)
			}
			if string(actual) != "ELF-fixture-binary" || *calls != 2 {
				t.Fatal("candidate or request count mismatch")
			}
			if leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(dest), ".core-candidate-*")); len(leftovers) != 0 {
				t.Fatal("temporary file leaked")
			}
		})
	}
}

func TestDownloadRejectsBadMetadata(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing-digest", func(m map[string]any) { m["assets"].([]any)[0].(map[string]any)["digest"] = "" }},
		{"bad-digest", func(m map[string]any) {
			m["assets"].([]any)[0].(map[string]any)["digest"] = "sha256:" + strings.Repeat("z", 64)
		}},
		{"foreign-asset", func(m map[string]any) {
			m["assets"].([]any)[0].(map[string]any)["browser_download_url"] = "https://evil.example/core"
		}},
		{"wrong-tag", func(m map[string]any) { m["tag_name"] = "v1.0.0" }},
		{"draft", func(m map[string]any) { m["draft"] = true }},
		{"prerelease", func(m map[string]any) { m["prerelease"] = true }},
		{"missing-asset", func(m map[string]any) { m["assets"] = []any{} }},
		{"duplicate-asset", func(m map[string]any) { a := m["assets"].([]any)[0]; m["assets"] = []any{a, a} }},
		{"zero-size", func(m map[string]any) { m["assets"].([]any)[0].(map[string]any)["size"] = 0 }},
		{"oversize", func(m map[string]any) { m["assets"].([]any)[0].(map[string]any)["size"] = releaseLimits.archive + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, calls := mockDownload(t, goodArchive(t), tc.mutate)
			dest := filepath.Join(t.TempDir(), "candidate")
			if err := runFixture(t, d, dest, releaseLimits); err == nil {
				t.Fatal("accepted unsafe metadata")
			}
			if *calls != 1 {
				t.Fatal("archive requested before metadata verification")
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatal("candidate published")
			}
		})
	}
}

func TestDownloadRejectsArchive(t *testing.T) {
	binary := archiveEntry{fixtureRoot + "/sing-box", "binary-data", 0, ""}
	cases := []struct {
		name    string
		archive []byte
		mutate  func(map[string]any)
		limits  downloadLimits
	}{
		{name: "digest-mismatch", archive: goodArchive(t), mutate: func(m map[string]any) {
			m["assets"].([]any)[0].(map[string]any)["digest"] = "sha256:" + strings.Repeat("0", 64)
		}},
		{name: "traversal", archive: fixtureArchive(t, binary, archiveEntry{"../escape", "evil", 0, ""})},
		{name: "absolute", archive: fixtureArchive(t, binary, archiveEntry{"/escape", "evil", 0, ""})},
		{name: "windows-traversal", archive: fixtureArchive(t, binary, archiveEntry{`..\escape`, "evil", 0, ""})},
		{name: "symlink", archive: fixtureArchive(t, binary, archiveEntry{fixtureRoot + "/link", "", tar.TypeSymlink, "/etc/passwd"})},
		{name: "hardlink", archive: fixtureArchive(t, binary, archiveEntry{fixtureRoot + "/link", "", tar.TypeLink, fixtureRoot + "/sing-box"})},
		{name: "fifo", archive: fixtureArchive(t, binary, archiveEntry{fixtureRoot + "/fifo", "", tar.TypeFifo, ""})},
		{name: "duplicate", archive: fixtureArchive(t, binary, binary)},
		{name: "wrong-root", archive: fixtureArchive(t, archiveEntry{"elsewhere/sing-box", "binary", 0, ""})},
		{name: "missing-binary", archive: fixtureArchive(t, archiveEntry{fixtureRoot + "/LICENSE", "license", 0, ""})},
		{name: "empty-binary", archive: fixtureArchive(t, archiveEntry{fixtureRoot + "/sing-box", "", 0, ""})},
		{name: "truncated", archive: goodArchive(t)[:32]},
		{name: "not-gzip", archive: []byte("not gzip data")},
		{name: "binary-limit", archive: goodArchive(t), limits: downloadLimits{2 << 20, 128 << 20, 512 << 20, 4, 256}},
		{name: "entry-limit", archive: goodArchive(t), limits: downloadLimits{2 << 20, 128 << 20, 512 << 20, 192 << 20, 1}},
		{name: "expanded-limit", archive: gzipBytes(t, append(tarBytes(t, []archiveEntry{binary}), make([]byte, 8192)...)), limits: downloadLimits{2 << 20, 128 << 20, 4096, 192 << 20, 256}},
		{name: "metadata-limit", archive: goodArchive(t), limits: downloadLimits{16, 128 << 20, 512 << 20, 192 << 20, 256}},
	}
	badCRC := append([]byte{}, goodArchive(t)...)
	badCRC[len(badCRC)-8] ^= 0xff
	cases = append(cases, struct {
		name    string
		archive []byte
		mutate  func(map[string]any)
		limits  downloadLimits
	}{name: "gzip-crc", archive: badCRC})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			limits := tc.limits
			if limits.metadata == 0 {
				limits = releaseLimits
			}
			d, _ := mockDownload(t, tc.archive, tc.mutate)
			dest := filepath.Join(t.TempDir(), "candidate")
			if err := runFixture(t, d, dest, limits); err == nil {
				t.Fatal("accepted unsafe archive")
			}
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatal("candidate published on failure")
			}
			if leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(dest), ".core-candidate-*")); len(leftovers) != 0 {
				t.Fatal("temporary file leaked")
			}
		})
	}
}

func TestDownloadNoOverwrite(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "sing-box")
	original := []byte("running binary")
	if err := os.WriteFile(dest, original, 0700); err != nil {
		t.Fatal(err)
	}
	d, calls := mockDownload(t, goodArchive(t), nil)
	if err := runFixture(t, d, dest, releaseLimits); err == nil || *calls != 0 {
		t.Fatal("existing destination was not rejected before network")
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, original) {
		t.Fatal("existing binary changed")
	}
	dest = filepath.Join(t.TempDir(), "race-candidate")
	originalTransport := d.Client.Transport
	d.Client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Hostname() == "github.com" {
			if err := os.WriteFile(dest, original, 0700); err != nil {
				t.Fatal(err)
			}
		}
		return originalTransport.RoundTrip(req)
	})
	if err := runFixture(t, d, dest, releaseLimits); err == nil {
		t.Fatal("racing destination overwritten")
	}
	got, _ = os.ReadFile(dest)
	if !bytes.Equal(got, original) {
		t.Fatal("racing file changed")
	}
}

func TestDownloadValidationTimeoutAndRedirect(t *testing.T) {
	d, calls := mockDownload(t, goodArchive(t), nil)
	dest := filepath.Join(t.TempDir(), "candidate")
	for _, version := range []string{"../bad", "v1.14.7", "1.14.7-beta", "1.014.7", "1.14.7?x=y"} {
		if err := d.Download(context.Background(), version, dest); err == nil {
			t.Fatalf("bad version accepted: %s", version)
		}
	}
	if err := d.download(context.Background(), fixtureVersion, dest, "386", releaseLimits); err == nil {
		t.Fatal("unsupported arch accepted")
	}
	if err := d.Download(context.Background(), fixtureVersion, ""); err == nil {
		t.Fatal("empty destination accepted")
	}
	if *calls != 0 {
		t.Fatal("network before input validation")
	}
	d.Client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := d.Download(ctx, fixtureVersion, dest); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline lost: %v", err)
	}
	redirected := 0
	d.Client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		redirected++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://evil.example/archive"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	})}
	if err := d.Download(context.Background(), fixtureVersion, dest); err == nil || redirected != 1 {
		t.Fatal("foreign redirect followed")
	}
	for _, address := range []string{"http://github.com/a", "https://github.com.evil.example/a", "https://user@github.com/a", "https://github.com:444/a"} {
		u, _ := url.Parse(address)
		if releaseHost(u) {
			t.Fatalf("unsafe redirect host accepted: %s", address)
		}
	}
	u, _ := url.Parse("https://release-assets.githubusercontent.com/a")
	if !releaseHost(u) {
		t.Fatal("official CDN rejected")
	}
}

func TestDownloadStreamingBoundsAndLengths(t *testing.T) {
	archive := goodArchive(t)
	for _, tc := range []struct {
		name         string
		metadataSize int
		headerSize   int64
		archiveLimit int64
	}{
		{"stream-over-limit", len(archive) - 1, -1, int64(len(archive) - 1)},
		{"lying-size", len(archive) - 1, -1, releaseLimits.archive},
		{"bad-content-length", len(archive), int64(len(archive) + 1), releaseLimits.archive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := mockDownload(t, archive, func(m map[string]any) { m["assets"].([]any)[0].(map[string]any)["size"] = tc.metadataSize })
			transport := d.Client.Transport
			consumed := 0
			closed := false
			d.Client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				resp, err := transport.RoundTrip(req)
				if err == nil && req.URL.Hostname() == "github.com" {
					resp.ContentLength = tc.headerSize
					resp.Body = &trackedReadCloser{reader: resp.Body, consumed: &consumed, closed: &closed}
				}
				return resp, err
			})
			limits := releaseLimits
			limits.archive = tc.archiveLimit
			dest := filepath.Join(t.TempDir(), "candidate")
			if err := runFixture(t, d, dest, limits); err == nil {
				t.Fatal("archive bound/length failure accepted")
			}
			if !closed {
				t.Fatal("archive response body leaked")
			}
			if int64(consumed) > limits.archive+1 {
				t.Fatalf("stream consumed %d beyond limit %d", consumed, limits.archive)
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatal("invalid candidate published")
			}
		})
	}
}

type trackedReadCloser struct {
	reader   io.ReadCloser
	consumed *int
	closed   *bool
}

func (b *trackedReadCloser) Read(p []byte) (int, error) {
	n, e := b.reader.Read(p)
	*b.consumed += n
	return n, e
}
func (b *trackedReadCloser) Close() error { *b.closed = true; return b.reader.Close() }

func TestDownloadHTTPFailuresAndClientIsolation(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests, http.StatusInternalServerError} {
		d := Downloader{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("private response must not appear in error")), Request: req}, nil
		})}}
		if err := d.Download(context.Background(), fixtureVersion, filepath.Join(t.TempDir(), "candidate")); err == nil || strings.Contains(err.Error(), "private response") {
			t.Fatalf("bad HTTP error: %v", err)
		}
	}
	original := &http.Client{Timeout: 5 * time.Second}
	d := Downloader{Client: original}
	copy := d.client()
	if copy == original || original.CheckRedirect != nil || original.Timeout != 5*time.Second || copy.Timeout != 5*time.Second {
		t.Fatal("injected client mutated")
	}
	req, _ := http.NewRequest("GET", "https://github.com/release", nil)
	if err := copy.CheckRedirect(req, make([]*http.Request, 5)); err == nil {
		t.Fatal("redirect count not capped")
	}
	original.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("custom redirect policy") }
	if err := d.client().CheckRedirect(req, nil); err == nil || !strings.Contains(err.Error(), "custom redirect policy") {
		t.Fatal("injected redirect policy ignored")
	}
}
