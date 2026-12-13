package core

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagerReleaseVerification(t *testing.T) {
	const root = "GBOX-0.3.1"
	const file = root + "-linux-amd64-arm64.tar.gz"
	const url = "https://github.com/Breeeezever/GBOX/releases/download/v0.3.1/" + file
	for _, scenario := range []string{"amd64", "arm64", "bad-hash", "duplicate", "wrong-tag", "wrong-repository", "preview", "link", "missing"} {
		t.Run(scenario, func(t *testing.T) {
			arch := "amd64"
			if scenario == "arm64" {
				arch = "arm64"
			}
			entries := []archiveEntry{{root + "/vpskit-linux-amd64", "amd64", 0, ""}, {root + "/vpskit-linux-arm64", "arm64", 0, ""}}
			switch scenario {
			case "duplicate":
				entries = append(entries, entries[0])
			case "link":
				entries = append(entries, archiveEntry{root + "/docs/link", "", tar.TypeSymlink, "unwanted"})
			case "missing":
				entries = entries[1:]
			}
			archive := fixtureArchive(t, entries...)
			digest := fmt.Sprintf("sha256:%x", sha256.Sum256(archive))
			address, tag := url, "v0.3.1"
			switch scenario {
			case "bad-hash":
				digest = "sha256:" + strings.Repeat("0", 64)
			case "wrong-tag":
				tag = "v0.3.2"
			case "wrong-repository":
				address = strings.Replace(url, "Breeeezever", "invalid", 1)
			}
			meta, _ := json.Marshal(map[string]any{"tag_name": tag, "prerelease": scenario == "preview", "assets": []any{map[string]any{"browser_download_url": address, "name": file, "digest": digest, "size": len(archive)}}})
			d := Downloader{Client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				data := meta
				switch r.URL.String() {
				case apiRoot + GBOX + "/releases/tags/v0.3.1", apiRoot + GBOX + "/releases/latest":
					if r.Header.Get("Accept") != "application/vnd.github+json" {
						t.Fatal("API accept type")
					}
				case url:
					data = archive
				default:
					t.Fatalf("untrusted endpoint %s", r.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Header: http.Header{}}, nil
			})}}
			ctx := context.Background()
			latest, err := d.Latest(ctx, GBOX)
			if (scenario == "preview") != (err != nil) || err == nil && "v"+latest != tag {
				t.Fatalf("latest %q %v", latest, err)
			}
			dest := filepath.Join(t.TempDir(), "candidate")
			err = d.stage(ctx, GBOX, "0.3.1", dest, arch, releaseLimits)
			if scenario == arch {
				if err != nil {
					t.Fatal(err)
				}
				if b, _ := os.ReadFile(dest); string(b) != arch {
					t.Fatal("wrong arch")
				}
			} else if _, statErr := os.Stat(dest); err == nil || !os.IsNotExist(statErr) {
				t.Fatal("bad release published")
			}
		})
	}
}
func TestStableReleaseOrder(t *testing.T) {
	for _, v := range []string{"01.2.3", "1.2.03", "1.2.3-rc.1", "0.1", "1.2.3/4", "v1.2.3"} {
		if ValidVersion(GBOX, v) {
			t.Fatal(v)
		}
	}
	if ValidVersion(SingBox, "0.3.0") || ValidVersion("untrusted", "1.2.3") || CompareVersion("1.14.10", "1.14.9") <= 0 || CompareVersion("0.3.0", "1.0.0") >= 0 || CompareVersion("0.3.0", "0.3.0") != 0 {
		t.Fatal("release version guards")
	}
}
