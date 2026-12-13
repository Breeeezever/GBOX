package core

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"vpskit/internal/model"
)

var stableVersion = regexp.MustCompile(`^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

type downloadLimits struct {
	metadata, archive, expanded, binary int64
	entries                             int
}

var releaseLimits = downloadLimits{2 << 20, 128 << 20, 512 << 20, 192 << 20, 256}

// Downloader accepts an injected HTTP client, including a mock RoundTripper.
// All initial URLs remain pinned to the official repository and redirects are
// restricted to GitHub's HTTPS release hosts even with a custom client.
type Downloader struct{ Client *http.Client }

// Download stages a verified official Linux musl binary at a NEW destination.
// It never replaces an existing file, including an installed or running core.
// The caller owns checking and transactional activation of this candidate.
func Download(ctx context.Context, version, destination string) error {
	return (Downloader{}).Download(ctx, version, destination)
}

func (d Downloader) Download(ctx context.Context, version, destination string) error {
	return d.download(ctx, version, destination, runtime.GOARCH, releaseLimits)
}

func (d Downloader) download(ctx context.Context, version, destination, arch string, limits downloadLimits) error {
	return d.stage(ctx, SingBox, version, destination, arch, limits)
}

func (d Downloader) stage(ctx context.Context, repo, version, destination, arch string, limits downloadLimits) error {
	if !ValidVersion(repo, version) {
		return fmt.Errorf("expected a stable release version for %s", repo)
	}
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("release download: unsupported architecture %q", arch)
	}
	if err := candidateDestination(destination); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	client := d.client()
	if d.Client == nil {
		defer client.CloseIdleConnections()
	}
	assetName := fmt.Sprintf("sing-box-%s-linux-%s-musl.tar.gz", version, arch)
	root, executable := strings.TrimSuffix(assetName, ".tar.gz"), "sing-box"
	if repo == GBOX {
		root, executable = "GBOX-"+version, "vpskit-linux-"+arch
		assetName = root + "-linux-amd64-arm64.tar.gz"
	}
	meta, err := get(ctx, client, apiRoot+repo+"/releases/tags/v"+version)
	if err != nil {
		return fmt.Errorf("release metadata: %w", err)
	}
	body, err := readBounded(contextReader{ctx, meta.Body}, limits.metadata)
	meta.Body.Close()
	if err != nil {
		return fmt.Errorf("release metadata: %w", err)
	}
	var release struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Assets     []struct {
			Name   string `json:"name"`
			URL    string `json:"browser_download_url"`
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return fmt.Errorf("release metadata: invalid JSON: %w", err)
	}
	if release.Tag != "v"+version || release.Draft || release.Prerelease {
		return fmt.Errorf("release metadata: expected stable tag v%s", version)
	}
	officialURL := "https://github.com/" + repo + "/releases/download/v" + version + "/" + assetName
	expectedDigest := ""
	expectedSize := int64(0)
	found := 0
	for _, a := range release.Assets {
		if a.Name != assetName {
			continue
		}
		found++
		if a.URL != officialURL {
			return fmt.Errorf("release metadata: asset URL is not the official release URL")
		}
		expectedDigest = a.Digest
		expectedSize = a.Size
	}
	if found != 1 {
		return fmt.Errorf("release metadata: expected one official release asset, found %d", found)
	}
	if !strings.HasPrefix(expectedDigest, "sha256:") || len(expectedDigest) != 71 {
		return fmt.Errorf("release metadata: SHA256 digest is required")
	}
	digest, err := hex.DecodeString(strings.TrimPrefix(expectedDigest, "sha256:"))
	if err != nil {
		return fmt.Errorf("release metadata: invalid SHA256 digest")
	}
	if expectedSize <= 0 || expectedSize > limits.archive {
		return fmt.Errorf("release metadata: asset size exceeds limit or is invalid")
	}
	response, err := get(ctx, client, officialURL)
	if err != nil {
		return fmt.Errorf("release archive: %w", err)
	}
	defer response.Body.Close()
	if response.ContentLength > limits.archive || (response.ContentLength >= 0 && response.ContentLength != expectedSize) {
		return fmt.Errorf("release archive: unexpected content length")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return fmt.Errorf("release candidate directory: %w", err)
	}
	candidate, err := os.CreateTemp(filepath.Dir(destination), ".core-candidate-*")
	if err != nil {
		return fmt.Errorf("release candidate: %w", err)
	}
	candidateName := candidate.Name()
	defer os.Remove(candidateName)
	defer candidate.Close()
	compressed := &io.LimitedReader{R: contextReader{ctx, response.Body}, N: limits.archive + 1}
	hash := sha256.New()
	hashed := io.TeeReader(compressed, hash)
	gz, err := gzip.NewReader(hashed)
	if err != nil {
		return fmt.Errorf("release archive gzip: %w", err)
	}
	defer gz.Close()
	expanded := &io.LimitedReader{R: gz, N: limits.expanded + 1}
	if err := extractMember(expanded, candidate, root, executable, limits); err != nil {
		return fmt.Errorf("release archive extraction: %w", err)
	}
	// tar EOF alone does not validate gzip CRC, concatenated streams or padding.
	// Drain through both counters before accepting the compressed SHA256 digest.
	if _, err := io.Copy(io.Discard, expanded); err != nil {
		return fmt.Errorf("release archive gzip integrity: %w", err)
	}
	if expanded.N <= 0 {
		return fmt.Errorf("release archive: expanded size exceeds limit")
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("release archive gzip: %w", err)
	}
	if _, err := io.Copy(io.Discard, hashed); err != nil {
		return fmt.Errorf("release archive read: %w", err)
	}
	if compressed.N <= 0 {
		return fmt.Errorf("release archive: compressed size exceeds limit")
	}
	if limits.archive+1-compressed.N != expectedSize {
		return fmt.Errorf("release archive: asset size mismatch")
	}
	if subtle.ConstantTimeCompare(hash.Sum(nil), digest) != 1 {
		return fmt.Errorf("release archive: SHA256 mismatch")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := candidate.Chmod(0755); err != nil {
		return fmt.Errorf("release candidate permissions: %w", err)
	}
	if err := candidate.Sync(); err != nil {
		return fmt.Errorf("release candidate sync: %w", err)
	}
	if err := candidate.Close(); err != nil {
		return fmt.Errorf("release candidate close: %w", err)
	}
	// Same-directory link publishes atomically with no overwrite, including races.
	// Do not fall back to Rename: it could replace an existing/running binary.
	if err := os.Link(candidateName, destination); err != nil {
		return fmt.Errorf("release candidate publication (destination must be new): %w", err)
	}
	return nil
}

func candidateDestination(destination string) error {
	if strings.TrimSpace(destination) == "" {
		return fmt.Errorf("release candidate destination is empty")
	}
	abs, err := filepath.Abs(destination)
	if err != nil {
		return fmt.Errorf("release candidate path: %w", err)
	}
	same := func(a, b string) bool {
		if runtime.GOOS == "windows" {
			return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
		}
		return filepath.Clean(a) == filepath.Clean(b)
	}
	installed, _ := filepath.Abs(model.PathsAt("").Core())
	if same(abs, installed) {
		return fmt.Errorf("core download requires a candidate path, not the installed core")
	}
	if executable, err := os.Executable(); err == nil && same(abs, executable) {
		return fmt.Errorf("core download cannot overwrite the running program")
	}
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("release candidate destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("release candidate destination: %w", err)
	}
	return nil
}

func extractMember(reader io.Reader, destination io.Writer, root, executable string, limits downloadLimits) error {
	tr := tar.NewReader(reader)
	found, entries := false, 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > limits.entries {
			return fmt.Errorf("too many archive entries")
		}
		name := strings.TrimPrefix(h.Name, "./")
		name = strings.TrimSuffix(name, "/")
		if name == "" || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("unsafe archive path")
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA && h.Typeflag != tar.TypeDir {
			return fmt.Errorf("archive links and special files are forbidden")
		}
		if h.Size < 0 || h.Size > limits.expanded {
			return fmt.Errorf("archive member exceeds size limit")
		}
		if h.Typeflag == tar.TypeDir {
			if h.Size != 0 {
				return fmt.Errorf("archive directory contains data")
			}
			continue
		}
		if path.Base(name) != executable {
			continue
		}
		if name != root+"/"+executable && name != strings.TrimSuffix(root, "-musl")+"/"+executable {
			return fmt.Errorf("unexpected executable path")
		}
		if found {
			return fmt.Errorf("duplicate executable")
		}
		if h.Size <= 0 || h.Size > limits.binary {
			return fmt.Errorf("binary size exceeds limit or is empty")
		}
		if _, err := io.CopyN(destination, tr, h.Size); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return fmt.Errorf("archive contains no executable")
	}
	return nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response exceeds size limit")
	}
	return data, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func get(ctx context.Context, client *http.Client, address string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vpskit/"+model.Version)
	req.Header.Set("Accept", "application/octet-stream")
	if strings.HasPrefix(address, apiRoot) {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		if response.StatusCode == 403 || response.StatusCode == 429 {
			return nil, fmt.Errorf("GitHub HTTP %d，访问被拒绝或限流，请稍后重试或使用已核验的本地发行包", response.StatusCode)
		}
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	if encoding := response.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		response.Body.Close()
		return nil, fmt.Errorf("unexpected HTTP content encoding")
	}
	return response, nil
}

func (d Downloader) client() *http.Client {
	client := http.Client{}
	if d.Client != nil {
		client = *d.Client
	} else {
		transport := &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConns: 10, IdleConnTimeout: 30 * time.Second, ForceAttemptHTTP2: true}
		transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		transport.TLSHandshakeTimeout = 10 * time.Second
		transport.ResponseHeaderTimeout = 15 * time.Second
		transport.DisableCompression = true
		client.Transport = transport
	}
	if client.Timeout <= 0 || client.Timeout > 2*time.Minute {
		client.Timeout = 2 * time.Minute
	}
	originalRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many release redirects")
		}
		if !releaseHost(req.URL) {
			return fmt.Errorf("release redirect is not an approved GitHub HTTPS host")
		}
		if originalRedirect != nil {
			return originalRedirect(req, via)
		}
		return nil
	}
	return &client
}

func releaseHost(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	switch u.Hostname() {
	case "github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return true
	}
	return false
}
