//go:build linux

package platform

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpskit/internal/model"
)

// Opt-in real systemd job scheduling, using the user's runtime manager only.
// Fixtures never bind network sockets, change firewall rules or enable units.
func TestLiveSystemdDependencyTransitions(t *testing.T) {
	if os.Getenv("VPSKIT_SYSTEMD_USER_TEST") != "1" {
		t.Skip("set VPSKIT_SYSTEMD_USER_TEST=1 on a Linux host with an unused user systemd manager")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ctl := func(args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "systemctl", append([]string{"--user"}, args...)...).CombinedOutput()
	}
	if out, err := ctl("is-system-running"); err != nil {
		t.Fatalf("user systemd unavailable: %v: %s", err, out)
	}
	p := model.PathsAt(t.TempDir())
	files, err := ServiceFiles(p, "systemd")
	if err != nil {
		t.Fatal(err)
	}
	var units []string
	for name := range files {
		unit := filepath.Base(name)
		out, _ := ctl("show", "--property=LoadState", "--value", unit)
		if strings.TrimSpace(string(out)) != "not-found" {
			t.Fatalf("refusing to replace existing user unit %s: %s", unit, out)
		}
		units = append(units, unit)
	}
	// Register cleanup before linking the first fixture. disable removes runtime
	// links only; none of these fixtures is registered for automatic startup.
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		for _, action := range []string{"stop", "disable", "reset-failed"} {
			args := append([]string{"--user", action}, units...)
			if action == "disable" {
				args = append([]string{"--user", action, "--runtime"}, units...)
			}
			out, e := exec.CommandContext(cleanup, "systemctl", args...).CombinedOutput()
			if e != nil && action != "reset-failed" {
				t.Errorf("cleanup %s: %v: %s", action, e, out)
			}
		}
		_ = exec.CommandContext(cleanup, "systemctl", "--user", "daemon-reload").Run()
	})
	flag := filepath.Join(p.Data, "needs-web")
	events := filepath.Join(p.Data, "events")
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(p.Self, fmt.Sprintf(`#!/bin/sh
case "$1" in
 service-needed) cat %s ;;
 recover-boot) echo recover >> %s ;;
 hop-apply) echo hop >> %s ;;
 serve) echo web >> %s; exec sleep infinity ;;
 renew) exit 0 ;;
 *) exit 1 ;;
esac
`, shellQuote(flag), shellQuote(events), shellQuote(events), shellQuote(events)), 0700)
	write(p.Core(), "#!/bin/sh\necho core >> "+shellQuote(events)+"\nexec sleep infinity\n", 0700)
	for name, body := range files {
		if strings.HasSuffix(name, "vpskit-core.service") {
			body = append(body, []byte("\n[Unit]\nStartLimitIntervalSec=60\nStartLimitBurst=1\n")...)
		}
		// The test need not schedule real renewals.
		if strings.HasSuffix(name, ".timer") {
			body = []byte("[Timer]\nOnActiveSec=1h\nUnit=vpskit-renew.service\n")
		}
		write(name, string(body), 0600)
		if out, err := ctl("link", "--runtime", name); err != nil {
			t.Fatalf("link: %v: %s", err, out)
		}
	}
	m := &Manager{Paths: p, Init: "systemd", Run: func(c context.Context, command string, args ...string) ([]byte, error) {
		if command == "nft" {
			return nil, nil
		} // no host firewall access
		if command != "systemctl" {
			return nil, fmt.Errorf("unexpected fixture command %s", command)
		}
		return exec.CommandContext(c, command, append([]string{"--user"}, args...)...).CombinedOutput()
	}}
	s := testState(t)
	for _, need := range []bool{true, false, true} {
		write(flag, fmt.Sprintf("%t\n", need), 0600)
		for _, kind := range []string{"reality", "anytls", "ws"} {
			s.Nodes[kind].Enabled = need
		}
		// Each Start must reset the very low start limit from the previous
		// successful activation. A skipped web ExecCondition must not block core.
		if err := m.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		if err := m.Start(ctx, s); err != nil {
			t.Fatalf("needs-web=%t: %v", need, err)
		}
		out, err := ctl("is-active", "vpskit-core.service")
		if err != nil || strings.TrimSpace(string(out)) != "active" {
			t.Fatalf("core inactive: %v: %s", err, out)
		}
		out, _ = ctl("is-active", "vpskit-web.service")
		if got := strings.TrimSpace(string(out)) == "active"; got != need {
			t.Fatalf("web active=%t, want %t: %s", got, need, out)
		}
	}
	log, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	text := string(log)
	if !strings.HasPrefix(text, "recover\n") || !strings.Contains(text, "hop\n") || !strings.Contains(text, "core\n") {
		t.Fatalf("missing ordered dependency execution: %s", text)
	}
	t.Logf("real systemd self -> external-only -> self transition passed; events:\n%s", text)
}
