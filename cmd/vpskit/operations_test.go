package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"vpskit/internal/app"
	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/store"
	"vpskit/internal/updater"
)

func TestUpdatePlansAndLocalMigration(t *testing.T) {
	ctx := context.Background()
	for _, args := range [][]string{{"check", "--yes"}, {"core", "--manager-version", "1.2.3"}, {"manager", "--core-version", "1.14.8"}, {"all", "--core-file", "binary"}, {"core", "--core-version=latest"}, {"manager", "--manager-version=0.3.0-rc"}, {"local", "--manager-version=1.1.0"}, {"local", "--core-file="}, {"all", "--core-version="}} {
		if _, err := parseUpdate(args); err == nil {
			t.Fatal(args)
		}
	}
	for _, tc := range []struct {
		scope, m, c string
		calls       int
	}{{"all", "0.3.1", "1.14.10", 2}, {"check", "0.3.1", "1.14.10", 2}, {"core", "0.2.4", "1.14.10", 1}, {"manager", "0.3.1", "1.14.9", 1}, {"local", model.Version, "1.14.9", 0}} {
		o, err := parseUpdate([]string{tc.scope})
		if err != nil || o.yes {
			t.Fatal(tc, err)
		}
		count := 0
		plan, err := o.Resolve(ctx, updater.Build{Version: "0.2.4", Channel: updater.Legacy}, "1.14.9", updater.Current(), func(_ context.Context, repo string) (string, error) {
			count++
			if repo == core.GBOX {
				return "0.3.1", nil
			}
			return "1.14.10", nil
		})
		m, c := plan.Manager.Version, plan.Core
		if err != nil || m != tc.m || c != tc.c || count != tc.calls {
			t.Fatal(tc, m, c, count, err)
		}
	}
	o, err := parseUpdate([]string{"all", "--manager-version", "0.3.0", "--core-version", "1.14.8", "--yes"})
	if err != nil || !o.yes {
		t.Fatal(err)
	}
	if _, err = o.Resolve(ctx, updater.Build{Version: "0.3.0"}, "1.14.9", updater.Current(), nil); err == nil {
		t.Fatal("accepted downgrade")
	}
}

func TestAllUpdateRestoresManagerCoreAndState(t *testing.T) {
	for _, fail := range []bool{false, true} {
		p := model.PathsAt(t.TempDir())
		s := nodeFixture(t)
		s.Subscription, _ = model.NewSubscription()
		old, _ := model.Encode(s)
		originals := map[string][]byte{p.State(): old, p.Applied(): old, p.Self: []byte("old manager"), p.Core(): []byte("old core"), filepath.Join(p.Etc, "cloudflare-token"): []byte("old file")}
		for path, data := range originals {
			if err := store.Atomic(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		s.CoreVersion = "1.14.10"
		engine := app.Engine{Paths: p, Services: &activationServices{fail: fail}, Check: func(context.Context, string, string) error { return nil }}
		err := engine.Apply(context.Background(), s, app.Options{Prepare: func(context.Context) error {
			for _, path := range []string{p.Self, p.Core(), filepath.Join(p.Etc, "cloudflare-token")} {
				if err := store.Atomic(path, []byte("candidate"), 0600); err != nil {
					return err
				}
			}
			return nil
		}})
		if (err != nil) != fail {
			t.Fatal(fail, err)
		}
		for path, old := range originals {
			b, err := os.ReadFile(path)
			if err != nil || bytes.Equal(old, b) != fail {
				t.Fatalf("transaction failed %v %s %v", fail, filepath.Base(path), err)
			}
		}
		actual, err := model.Load(p.Applied())
		if err != nil || actual.Subscription.Token != s.Subscription.Token {
			t.Fatal("subscription changed")
		}
	}
}
func TestNodeSpecificChangesAndViews(t *testing.T) {
	s := nodeFixture(t)
	before := model.Clone(s)
	for _, args := range [][]string{{"ws", "--hop=20000-20010"}, {"ws", "--obfs=none"}, {"ws", "--target=self"}, {"hy2", "--path=/hello"}, {"anytls", "--sni=example.com"}, {"reality", "--target=external"}, {"ws", "--enabled=false", "--cdn=false"}} {
		o, err := parseNode(args)
		if err == nil {
			_, err = o.candidate(s)
		}
		if err == nil {
			t.Fatal(args)
		}
	}
	for _, args := range [][]string{{"hy2", "--hop=20000-20003,21000-21002", "--hop-seconds=12", "--obfs=salamander"}, {"ws", "--host=cdn.example.org", "--path=/test-secret", "--cdn=true"}, {"anytls", "--target=external", "--sni=site.example.net", "--target-port=10443"}} {
		o, err := parseNode(args)
		if err != nil {
			t.Fatal(err)
		}
		c, err := o.candidate(s)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err = previewNode(&b, s, c, o.kind); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{c.Nodes["hy2"].ObfsPassword, c.Nodes["ws"].Path, c.Nodes["anytls"].PrivateKey} {
			if strings.Contains(b.String(), secret) {
				t.Fatal("sensitive preview")
			}
		}
		exports, err := client.Render(c)
		if err != nil {
			t.Fatal(err)
		}
		switch o.kind {
		case "hy2":
			if !bytes.Contains(exports["sing-box.json"], []byte("21000:21002")) || !bytes.Contains(exports["mihomo.yaml"], []byte("20000-20003,21000-21002")) || !bytes.Contains(exports["links.txt"], []byte("20000-20003%2C21000-21002")) {
				t.Fatal("inconsistent hop ranges")
			}
		case "ws":
			if !c.Nodes["ws"].CDN || c.Nodes["ws"].Path != "/test-secret" {
				t.Fatal("ws")
			}
		case "anytls":
			if c.Nodes["anytls"].Target.Server != "site.example.net" || c.Nodes["anytls"].Target.Port != 10443 {
				t.Fatal("target")
			}
		}
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("changed input")
	}
}
func TestOfflineDomainSubscriptionPreserveSource(t *testing.T) {
	ctx := context.Background()
	s := nodeFixture(t)
	b, _ := model.Encode(s)
	d := t.TempDir()
	src := filepath.Join(d, "old.json")
	sub := filepath.Join(d, "sub.json")
	dst := filepath.Join(d, "new.json")
	if err := writeNew(src, b); err != nil {
		t.Fatal(err)
	}
	call := func(args ...string) {
		t.Helper()
		if err := run(ctx, args); err != nil {
			t.Fatal(args, err)
		}
	}
	call("subscription", "enable", "--config", src, "--out", sub, "--interval-hours", "12", "--port", "19443", "--external-port", "29443")
	call("domain", "set", "--config", sub, "--domain", "new.example.org", "--ws-domain", "ws.example.org", "--sub-domain", "sub.example.org", "--out", dst)
	c, err := model.Load(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(model.CertDomains(c), []string{"new.example.org", "sub.example.org", "ws.example.org"}) || c.Subscription.RefreshHours() != 12 || c.Nodes["ws"].UUID != s.Nodes["ws"].UUID {
		t.Fatal("domain migration")
	}
	call("subscription", "status", "--config", dst)
	call("domain", "set", "--config", dst, "--domain=next.example.org", "--dry-run")
	for _, args := range [][]string{{"subscription", "rotate", "--config", dst, "--out", src}, {"domain", "set", "--config", sub, "--out", src, "--domain=new.example.net"}, {"subscription", "enable", "--config", sub, "--out", src, "--interval-hours=0"}, {"domain", "set", "--config", src, "--dry-run", "--sub-domain=new.example.net"}} {
		if err := run(ctx, args); err == nil {
			t.Fatal(args)
		}
	}
	if got, err := os.ReadFile(src); err != nil || !bytes.Equal(got, b) {
		t.Fatal("source overwritten")
	}
	if _, err = os.Stat(filepath.Join(d, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created default state")
	}
}
