package updater

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"vpskit/internal/core"
)

func TestBuildCompatibility(t *testing.T) {
	const first = "vpskit 0.4.0 (linux/amd64), tested sing-box 1.14.9\n"
	sha := strings.Repeat("a", 40)
	for _, tc := range []struct {
		extra, channel string
		validRelease   bool
	}{
		{"", Legacy, false}, {"channel=preview commit=unknown", Preview, false}, {"channel=preview commit=" + sha + "-dirty", Preview, false},
		{"channel=stable commit=" + sha, Stable, true}, {"channel=stable commit=unknown", "", false}, {"channel=stable commit=" + sha + "-dirty", "", false}, {"channel=custom commit=" + sha, "", false}, {"channel=stable commit=invalid", "", false}, {"unparsed", "", false},
	} {
		b, err := parseBuild(first+tc.extra, "amd64")
		if (err != nil) != (tc.channel == "") || b.Channel != tc.channel {
			t.Errorf("%q %v %v", tc.extra, b, err)
		}
		if err == nil && ((b.CheckRelease("0.4.0") == nil) != tc.validRelease || b.CheckRelease("0.4.1") == nil) {
			t.Fatal(b)
		}
	}
	if _, err := parseBuild(first, "arm64"); err == nil {
		t.Fatal("foreign platform")
	}
	old, err := parseBuild(strings.Replace(first, "0.4.0", "0.2.4", 1), "amd64")
	if err != nil || old.CheckRelease("0.2.4") != nil {
		t.Fatal(old, err)
	}
}

func TestUpdatePolicy(t *testing.T) {
	current := Build{"0.4.0", Stable, strings.Repeat("a", 40)}
	preview := Build{current.Version, Preview, strings.Repeat("b", 40)}
	next := Build{current.Version, Preview, strings.Repeat("c", 40)}
	const installed = "1.14.9"
	for _, tc := range []struct {
		name                    string
		r                       Request
		installed, local        Build
		latest                  string
		change, coreChange, bad bool
	}{
		{"older-stable", Request{Scope: "manager"}, preview, Build{}, "0.3.9", false, false, false},
		{"promotion", Request{Scope: "check"}, preview, Build{}, "0.4.0", true, false, false},
		{"stable", Request{Scope: "all"}, current, Build{}, "0.4.0", false, false, false},
		{"newer", Request{Scope: "manager"}, current, Build{}, "0.4.1", true, false, false},
		{"force", Request{Scope: "manager", Reinstall: true}, current, Build{}, "", true, false, false},
		{"force-lower", Request{Scope: "all", ManagerVersion: "0.3.2", Reinstall: true}, current, Build{}, "", false, false, true},
		{"local-lower", Request{Scope: "local", Reinstall: true}, current, Build{Version: "0.3.2"}, "", false, false, true},
		{"local-changed", Request{Scope: "local"}, preview, next, "", true, false, false},
		{"local-unchanged", Request{Scope: "local"}, preview, preview, "", false, false, false},
		{"core-file", Request{Scope: "local", CoreVersion: installed, CoreFile: "file"}, current, current, "", false, true, false},
		{"core-only", Request{Scope: "core", CoreVersion: "1.14.10"}, preview, Build{}, "", false, true, false},
		{"core-force", Request{Scope: "core", Reinstall: true}, current, Build{}, "", false, false, true},
		{"bad-tag", Request{Scope: "manager"}, current, Build{}, "x", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := tc.r.Resolve(context.Background(), tc.installed, installed, tc.local, func(_ context.Context, repo string) (string, error) {
				if tc.latest == "" {
					t.Fatal("unexpected network request")
				}
				if repo == core.SingBox {
					return "1.14.8", nil
				}
				return tc.latest, nil
			})
			if (err != nil) != tc.bad || err == nil && (p.ReplaceManager != tc.change || p.ReplaceCore != tc.coreChange || !tc.change && p.Manager != tc.installed || !tc.coreChange && p.Core != installed) {
				t.Fatal(p, err)
			}
		})
	}
}
func TestBinaryComparison(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.WriteFile(a, []byte("same"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"same", "diff", "other"} {
		if err := os.WriteFile(b, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if eq, err := SameBinary(a, b); err != nil || eq != (s == "same") {
			t.Fatal(eq, err)
		}
	}
	if _, err := SameBinary(dir, b); err == nil {
		t.Fatal("directory")
	}
}
