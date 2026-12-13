package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpskit/internal/model"
)

type fakeRunner struct {
	t     *testing.T
	calls [][]string
	fn    func(string, []string) ([]byte, error)
}

func (f *fakeRunner) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.t.Helper()
	if _, ok := ctx.Deadline(); !ok {
		f.t.Fatal("Runner command has no timeout")
	}
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.fn != nil {
		return f.fn(name, args)
	}
	return nil, nil
}
func (f *fakeRunner) contains(text string) bool {
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), text) {
			return true
		}
	}
	return false
}
func testManager(t *testing.T, init string) (*Manager, *fakeRunner) {
	t.Helper()
	f := &fakeRunner{t: t}
	return &Manager{Paths: model.PathsAt(t.TempDir()), Init: init, Run: f.run}, f
}
func testState(t *testing.T) *model.State {
	t.Helper()
	s, e := model.New()
	if e != nil {
		t.Fatal(e)
	}
	s.Server = "203.0.113.1"
	s.Domain = "example.com"
	s.RealityMode = "self"
	s.Nodes["ws"].Host = "example.com"
	return s
}
func callKey(name string, args []string) string {
	return strings.Join(append([]string{name}, args...), " ")
}

func TestServiceFilesAreCompleteAndDoNotRequireNginx(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			files, e := ServiceFiles(p, init)
			if e != nil {
				t.Fatal(e)
			}
			want := 6
			if init == "openrc" {
				want = 6
			}
			if len(files) != want {
				t.Fatalf("got %d managed files, want %d", len(files), want)
			}
			var all strings.Builder
			for path, b := range files {
				if !filepath.IsAbs(path) {
					t.Errorf("nonabsolute path %s", path)
				}
				all.Write(b)
			}
			text := all.String()
			for _, need := range []string{"serve", "hop-apply", "renew", "vpskit-core", "vpskit-web"} {
				if !strings.Contains(text, need) {
					t.Errorf("missing %s", need)
				}
			}
			if strings.Contains(text, "nginx") {
				t.Fatal("unexpected nginx dependency")
			}
			if init == "openrc" {
				if !strings.Contains(text, "2097152") || !strings.Contains(text, "mktemp") {
					t.Fatal("missing bounded cron log rotation")
				}
			}
		})
	}
	if _, e := ServiceFiles(model.PathsAt(t.TempDir()), "unknown"); e == nil {
		t.Fatal("accepted unsupported init")
	}
	p := model.PathsAt(t.TempDir())
	p.Self += "\nExecStart=malicious"
	if _, e := ServiceFiles(p, "systemd"); e == nil {
		t.Fatal("accepted service injection")
	}
	if got := systemdQuote("/a b/%x/$q"); got != `"/a b/%%x/$$q"` {
		t.Fatalf("bad systemd escaping %q", got)
	}
	if got := shellQuote("a'b"); got != `'a'"'"'b'` {
		t.Fatalf("bad shell escaping %q", got)
	}
}
func TestInstallOnlyWritesAndReloads(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			m, f := testManager(t, init)
			ctx := context.Background()
			if e := m.Install(ctx); e != nil {
				t.Fatal(e)
			}
			files, _ := ServiceFiles(m.Paths, init)
			for path, want := range files {
				got, e := os.ReadFile(path)
				if e != nil || string(got) != string(want) {
					t.Fatalf("managed file %s: %v", path, e)
				}
			}
			for _, c := range f.calls {
				key := strings.Join(c, " ")
				for _, bad := range []string{" enable ", " restart ", " start ", "rc-update add", "apk ", "apt ", "yum "} {
					if strings.Contains(key, bad) {
						t.Fatalf("Install performed activation/package modification: %s", key)
					}
				}
			}
			if init == "systemd" && !f.contains("systemctl daemon-reload") {
				t.Fatal("no daemon reload")
			}
		})
	}
}
func TestPreflightRequiresDependenciesBeforeChanges(t *testing.T) {
	m, f := testManager(t, "systemd")
	f.fn = func(name string, args []string) ([]byte, error) {
		if name == "sh" {
			return nil, errors.New("missing")
		}
		t.Fatalf("unexpected command %s", name)
		return nil, nil
	}
	if e := m.Preflight(context.Background(), testState(t)); e == nil || !strings.Contains(e.Error(), "install systemd") {
		t.Fatalf("missing actionable dependency error: %v", e)
	}
}
func TestPreflightOwnedListeners(t *testing.T) {
	for _, tc := range []struct {
		name, exe, cgroup, pids string
		ok                      bool
	}{
		{"owned", "core", "0::/system.slice/vpskit-core.service\n", "pid=11", true},
		{"replaced running inode", "deleted-core", "0::/system.slice/vpskit-core.service\n", "pid=11", true},
		{"name spoof", "other", "0::/system.slice/vpskit-core.service\n", "pid=11", false},
		{"outside service", "core", "0::/user.slice/vpskit-core.service-evil\n", "pid=11", false},
		{"hidden pid", "core", "0::/system.slice/vpskit-core.service\n", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, f := testManager(t, "systemd")
			s := testState(t)
			f.fn = func(name string, args []string) ([]byte, error) {
				switch name {
				case "ss":
					return []byte(fmt.Sprintf("tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\"sing-box\",%s,fd=3))\n", tc.pids)), nil
				case "readlink":
					if tc.exe == "deleted-core" {
						return []byte(m.Paths.Core() + " (deleted)"), nil
					}
					if tc.exe == "core" {
						return []byte(m.Paths.Core()), nil
					}
					return []byte("/usr/bin/other"), nil
				case "cat":
					return []byte(tc.cgroup), nil
				}
				return nil, nil
			}
			e := m.Preflight(context.Background(), s)
			if (e == nil) != tc.ok {
				t.Fatalf("Preflight = %v; allowed %v", e, tc.ok)
			}
			if f.contains("kill") {
				t.Fatal("preflight killed owner")
			}
		})
	}
}
func TestPreflightIncludesUDPRangeAndLoopbackPorts(t *testing.T) {
	for _, line := range []string{"udp UNCONN 0 0 0.0.0.0:20004 0.0.0.0:*", "tcp LISTEN 0 128 [::1]:24443 [::]:*", "tcp LISTEN 0 128 127.0.0.1:10080 0.0.0.0:*"} {
		m, f := testManager(t, "systemd")
		s := testState(t)
		s.Nodes["hy2"].Hop = "20000-20010"
		f.fn = func(name string, args []string) ([]byte, error) {
			if name == "ss" {
				return []byte(line), nil
			}
			return nil, nil
		}
		if e := m.Preflight(context.Background(), s); e == nil {
			t.Errorf("accepted conflicting listener %s", line)
		}
	}
}
func TestLoopGuardRejectsPerNodeOverrideToLocalPort(t *testing.T) {
	m, f := testManager(t, "systemd")
	s := testState(t)
	s.Nodes["anytls"].Target = &model.Target{Mode: "external", Server: "local.example", Port: 443}
	f.fn = func(name string, args []string) ([]byte, error) {
		switch name {
		case "ip":
			return []byte(`[{"addr_info":[{"local":"192.0.2.8"}]}]`), nil
		case "getent":
			return []byte("192.0.2.8 STREAM local.example\n"), nil
		}
		return nil, nil
	}
	if e := m.Preflight(context.Background(), s); e == nil || !strings.Contains(e.Error(), "loops") {
		t.Fatalf("missing loop error: %v", e)
	}
}
func TestHopUsesOnlyIsolatedAtomicNFTBatch(t *testing.T) {
	m, f := testManager(t, "systemd")
	s := testState(t)
	s.Nodes["hy2"].Hop = "20000-20100"
	var batch string
	var path string
	f.fn = func(name string, args []string) ([]byte, error) {
		if name != "nft" {
			t.Fatalf("unexpected command %s", name)
		}
		if callKey(name, args) == "nft list tables" {
			return []byte("table inet firewall\ntable inet vpskit\n"), nil
		}
		path = args[len(args)-1]
		data, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if batch != "" && batch != string(data) {
			t.Fatal("check/apply batches differ")
		}
		batch = string(data)
		return nil, nil
	}
	if e := m.Hop(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	for _, need := range []string{"delete table inet vpskit", "table inet vpskit", "udp dport 20000-20100", "redirect to :443"} {
		if !strings.Contains(batch, need) {
			t.Errorf("missing %s", need)
		}
	}
	if strings.Contains(batch, "flush") || strings.Contains(batch, "firewall") {
		t.Fatal("touched global firewall")
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("batch temp file retained")
	}
	if len(f.calls) != 3 {
		t.Fatalf("got %d nft calls", len(f.calls))
	}
}
func TestHopCheckFailureDoesNotApplyOrClear(t *testing.T) {
	m, f := testManager(t, "systemd")
	s := testState(t)
	s.Nodes["hy2"].Hop = "20000-20100"
	f.fn = func(name string, args []string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--check" {
			return nil, errors.New("rejected")
		}
		return nil, nil
	}
	if e := m.Hop(context.Background(), s); e == nil {
		t.Fatal("ignored nft validation failure")
	}
	if len(f.calls) != 2 {
		t.Fatalf("unexpected mutation after check failed: %v", f.calls)
	}
}
func TestHopClearDoesNotHideInspectionFailure(t *testing.T) {
	m, f := testManager(t, "systemd")
	f.fn = func(name string, args []string) ([]byte, error) {
		return []byte("Operation not permitted"), errors.New("denied")
	}
	if e := m.ClearHop(context.Background()); e == nil {
		t.Fatal("ignored nft permission failure")
	}
}
func TestHopRulesValidateAndDisabledIsEmpty(t *testing.T) {
	s := testState(t)
	rules, e := HopRules(s)
	if e != nil || rules != "" {
		t.Fatal("default hop is not disabled")
	}
	s.Nodes["hy2"].Hop = "20000-20100; flush ruleset"
	if _, e := HopRules(s); e == nil {
		t.Fatal("accepted injected range")
	}
	s.Nodes["hy2"].Enabled = false
	if rules, e := HopRules(s); e != nil || rules != "" {
		t.Fatal("disabled HY2 produced rules")
	}
}
func TestMissingUnitsAreFalse(t *testing.T) {
	m, f := testManager(t, "systemd")
	f.fn = func(name string, args []string) ([]byte, error) {
		return []byte("not-found\n"), errors.New("unit missing")
	}
	status, e := m.Status(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	enabled, e := m.Enabled(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	for k, v := range status {
		if v {
			t.Errorf("missing %s active", k)
		}
	}
	for k, v := range enabled {
		if v {
			t.Errorf("missing %s enabled", k)
		}
	}
}
func TestRestoreEnabledAndActiveDoNotNestCLI(t *testing.T) {
	m, f := testManager(t, "systemd")
	ctx := context.Background()
	desired := map[string]bool{"vpskit-core": true, "vpskit-web": false, "vpskit-hop": false, "vpskit-renew.timer": true, "ssh": false}
	if e := m.RestoreEnabled(ctx, desired); e != nil {
		t.Fatal(e)
	}
	if e := m.RestoreActive(ctx, testState(t), desired); e != nil {
		t.Fatal(e)
	}
	for _, need := range []string{"systemctl enable vpskit-core.service", "systemctl disable vpskit-web.service", "systemctl start vpskit-core.service", "systemctl stop vpskit-web.service", "systemctl start vpskit-renew.timer"} {
		if !f.contains(need) {
			t.Errorf("missing %s", need)
		}
	}
	for _, c := range f.calls {
		if c[0] == m.Paths.Self || strings.Contains(strings.Join(c, " "), "ssh") || strings.Contains(strings.Join(c, " "), "start vpskit-hop") {
			t.Fatalf("unexpected external/nested action %v", c)
		}
	}
}
func TestStartAppliesHopDirectlyAndBootEnableIsSeparate(t *testing.T) {
	m, f := testManager(t, "systemd")
	s := testState(t)
	s.Nodes["hy2"].Hop = "20000-20100"
	if e := m.Start(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	if !f.contains("nft --check -f") || !f.contains("systemctl restart vpskit-web.service") {
		t.Fatal("missing direct hop/web startup")
	}
	for _, c := range f.calls {
		if c[0] == m.Paths.Self || strings.Contains(strings.Join(c, " "), "start vpskit-hop.service") {
			t.Fatal("nested locking hop service")
		}
	}
}
func TestOpenRCStatusEnabledAndSupervisorOwnership(t *testing.T) {
	m, f := testManager(t, "openrc")
	f.fn = func(name string, args []string) ([]byte, error) {
		switch callKey(name, args) {
		case "rc-update show default":
			return []byte("vpskit-core | default\nvpskit-hop | default\n"), nil
		case "readlink /proc/11/exe":
			return []byte(m.Paths.Core()), nil
		case "cat /run/vpskit-core.pid":
			return []byte("10\n"), nil
		case "cat /proc/11/status":
			return []byte("Name: sing-box\nPPid:\t10\n"), nil
		}
		return nil, nil
	}
	enabled, e := m.Enabled(context.Background())
	if e != nil || !enabled["vpskit-core"] || enabled["vpskit-web"] {
		t.Fatalf("bad enabled snapshot %v %v", enabled, e)
	}
	if !m.owned(context.Background(), listener{pids: []string{"11"}}) {
		t.Fatal("OpenRC supervised child rejected")
	}
}
func TestCanceledContextNeverCallsRunner(t *testing.T) {
	m, f := testManager(t, "systemd")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := m.Reload(ctx); !errors.Is(e, context.Canceled) {
		t.Fatalf("got %v", e)
	}
	if len(f.calls) > 0 {
		t.Fatal("command invoked after cancellation")
	}
}
func TestBBRPreservesFirstValuesAndRestores(t *testing.T) {
	m, f := testManager(t, "systemd")
	values := map[string]string{bbrKeys[0]: "fq_codel", bbrKeys[1]: "cubic"}
	f.fn = func(name string, args []string) ([]byte, error) {
		if name == "sh" {
			return nil, nil
		}
		if name != "sysctl" {
			t.Fatalf("unexpected kernel/package command %s", name)
		}
		if args[0] == "-n" {
			if args[1] == "net.ipv4.tcp_available_congestion_control" {
				return []byte("reno cubic bbr\n"), nil
			}
			return []byte(values[args[1]]), nil
		}
		if args[0] == "-w" {
			p := strings.SplitN(args[1], "=", 2)
			values[p[0]] = p[1]
		}
		return nil, nil
	}
	ctx := context.Background()
	if e := m.BBR(ctx, "on"); e != nil {
		t.Fatal(e)
	}
	if e := m.BBR(ctx, "on"); e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(filepath.Join(m.Paths.Etc, "bbr-previous.json"))
	if e != nil {
		t.Fatal(e)
	}
	var saved map[string]string
	if e = json.Unmarshal(data, &saved); e != nil {
		t.Fatal(e)
	}
	if saved[bbrKeys[1]] != "cubic" {
		t.Fatal("second enable replaced original values")
	}
	if e := m.BBR(ctx, "off"); e != nil {
		t.Fatal(e)
	}
	if values[bbrKeys[0]] != "fq_codel" || values[bbrKeys[1]] != "cubic" {
		t.Fatalf("values not restored %v", values)
	}
	if _, e = os.Stat(filepath.Join(m.Paths.Etc, "bbr-previous.json")); !os.IsNotExist(e) {
		t.Fatal("saved values not cleared after restore")
	}
}
func TestBBRUnavailableDoesNotMutate(t *testing.T) {
	m, f := testManager(t, "systemd")
	f.fn = func(name string, args []string) ([]byte, error) {
		if name == "sysctl" {
			return []byte("reno cubic"), nil
		}
		return nil, nil
	}
	if e := m.BBR(context.Background(), "on"); e == nil || !strings.Contains(e.Error(), "running kernel") {
		t.Fatalf("missing kernel prerequisite error %v", e)
	}
	if f.contains("-w") || f.contains("modprobe") {
		t.Fatal("changed kernel settings")
	}
	if _, e := os.Stat(m.Paths.Etc); !os.IsNotExist(e) {
		t.Fatal("created files for unavailable BBR")
	}
}
func TestBBRRejectsUnsafeSavedValues(t *testing.T) {
	m, f := testManager(t, "systemd")
	if e := atomicWrite(filepath.Join(m.Paths.Etc, "bbr-previous.json"), []byte(`{"net.core.default_qdisc":"fq","net.ipv4.tcp_congestion_control":"cubic\nnet.ipv4.ip_forward=1"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.BBR(context.Background(), "off"); e == nil {
		t.Fatal("accepted unsafe saved values")
	}
	if f.contains("sysctl -w") {
		t.Fatal("wrote unsafe saved values")
	}
}
func TestUninstallOnlyRemovesOwnedServices(t *testing.T) {
	m, f := testManager(t, "systemd")
	ctx := context.Background()
	if e := m.Install(ctx); e != nil {
		t.Fatal(e)
	}
	other := m.systemPath("etc", "systemd", "system", "unrelated.service")
	if e := os.WriteFile(other, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(m.Paths.Data, 0700); e != nil {
		t.Fatal(e)
	}
	secret := filepath.Join(m.Paths.Data, "keep.txt")
	if e := os.WriteFile(secret, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := m.Uninstall(ctx); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{other, secret} {
		if _, e := os.Stat(p); e != nil {
			t.Fatalf("removed unrelated/data file %s", p)
		}
	}
	files, _ := ServiceFiles(m.Paths, m.Init)
	for p := range files {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			t.Errorf("managed file remains %s", p)
		}
	}
	if f.contains("flush ruleset") {
		t.Fatal("flushed firewall")
	}
}

func healthyRunner(t *testing.T, m *Manager, f *fakeRunner, s *model.State, late bool) {
	t.Helper()
	ssCalls := 0
	f.fn = func(name string, args []string) ([]byte, error) {
		if name == "systemctl" {
			return []byte("active\n"), nil
		}
		if name == "ss" {
			ssCalls++
			if late && ssCalls == 1 {
				return nil, nil
			}
			var b strings.Builder
			for _, p := range model.Ports(s, true) {
				if p.Purpose == "hy2-hop" {
					continue
				}
				addr := "0.0.0.0"
				pid := "11"
				if p.Purpose == "fallback" || p.Purpose == "ws-inner" {
					addr = "127.0.0.1"
				}
				if p.Purpose == "fallback" || p.Purpose == "ws" {
					pid = "12"
				}
				fmt.Fprintf(&b, "%s LISTEN 0 128 %s:%d 0.0.0.0:* users:((\"service\",pid=%s,fd=3))\n", p.Protocol, addr, p.Number, pid)
			}
			return []byte(b.String()), nil
		}
		if name == "readlink" {
			if strings.Contains(args[0], "/12/") {
				return []byte(m.Paths.Self), nil
			}
			return []byte(m.Paths.Core()), nil
		}
		if name == "cat" {
			service := "vpskit-core"
			if strings.Contains(args[0], "/12/") {
				service = "vpskit-web"
			}
			return []byte("0::/system.slice/" + service + ".service\n"), nil
		}
		if name == "nft" {
			h := s.Nodes["hy2"]
			lo, hi, _ := model.HopRange(h.Hop)
			return []byte(fmt.Sprintf("type nat hook prerouting priority dstnat; udp dport %d-%d counter packets 0 bytes 0 redirect to :%d", lo, hi, h.Port)), nil
		}
		return nil, nil
	}
}
func TestHealthyWaitsForOwnedSocketsAndSkipsVirtualHopPorts(t *testing.T) {
	m, f := testManager(t, "systemd")
	s := testState(t)
	s.Nodes["hy2"].Hop = "20000-20100"
	healthyRunner(t, m, f, s, true)
	if e := m.Healthy(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	count := 0
	for _, c := range f.calls {
		if c[0] == "ss" {
			count++
		}
	}
	if count < 2 {
		t.Fatal("Healthy did not retry startup")
	}
}
func TestHealthyCancellationIsBounded(t *testing.T) {
	m, f := testManager(t, "systemd")
	f.fn = func(name string, args []string) ([]byte, error) { return []byte("active"), nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := m.Healthy(ctx, testState(t)); !errors.Is(e, context.Canceled) {
		t.Fatalf("lost cancellation: %v", e)
	}
	if len(f.calls) != 0 {
		t.Fatal("ran command after cancellation")
	}
}
func TestStopDoesNotKillRenewalCaller(t *testing.T) {
	m, f := testManager(t, "systemd")
	if e := m.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	if f.contains("stop vpskit-renew.service") {
		t.Fatal("Stop killed its renewal caller")
	}
	if !f.contains("stop vpskit-renew.timer") {
		t.Fatal("renew timer remains active")
	}
}
func TestStatusDoesNotHideBrokenInitOrPermissions(t *testing.T) {
	for _, out := range []string{"Failed to connect to bus: No such file or directory", "Failed to get unit: Access denied", "Operation not permitted"} {
		m, f := testManager(t, "systemd")
		f.fn = func(name string, args []string) ([]byte, error) { return []byte(out), errors.New("failed") }
		if _, e := m.Status(context.Background()); e == nil {
			t.Errorf("hid init error %s", out)
		}
		if _, e := m.Enabled(context.Background()); e == nil {
			t.Errorf("hid enable query error %s", out)
		}
	}
}
func TestBBRPartialFailureRollsBackLiveValues(t *testing.T) {
	m, f := testManager(t, "systemd")
	values := map[string]string{bbrKeys[0]: "fq_codel", bbrKeys[1]: "cubic"}
	f.fn = func(name string, args []string) ([]byte, error) {
		if name == "sh" {
			return nil, nil
		}
		if args[0] == "-n" {
			if args[1] == "net.ipv4.tcp_available_congestion_control" {
				return []byte("bbr cubic"), nil
			}
			return []byte(values[args[1]]), nil
		}
		if args[0] == "-w" {
			p := strings.SplitN(args[1], "=", 2)
			if p[1] == "bbr" {
				return nil, errors.New("kernel rejected value")
			}
			values[p[0]] = p[1]
		}
		return nil, nil
	}
	if e := m.BBR(context.Background(), "on"); e == nil {
		t.Fatal("ignored sysctl failure")
	}
	if values[bbrKeys[0]] != "fq_codel" || values[bbrKeys[1]] != "cubic" {
		t.Fatalf("did not restore originals %v", values)
	}
	if _, e := os.Stat(m.systemPath("etc", "sysctl.d", "90-vpskit-bbr.conf")); !os.IsNotExist(e) {
		t.Fatal("failed BBR config retained")
	}
}

func TestHealthyRejectsExposedFallbackAndWrongService(t *testing.T) {
	for _, mode := range []string{"exposed fallback", "wrong process", "stale hop rule"} {
		t.Run(mode, func(t *testing.T) {
			m, f := testManager(t, "systemd")
			s := testState(t)
			s.Nodes["hy2"].Hop = "20000-20100"
			healthyRunner(t, m, f, s, false)
			original := f.fn
			f.fn = func(name string, args []string) ([]byte, error) {
				out, e := original(name, args)
				if mode == "exposed fallback" && name == "ss" {
					out = []byte(strings.ReplaceAll(string(out), "127.0.0.1:24443", "0.0.0.0:24443"))
				}
				if mode == "wrong process" && name == "readlink" && strings.Contains(args[0], "/12/") {
					out = []byte(m.Paths.Core())
				}
				if mode == "stale hop rule" && name == "nft" {
					out = []byte("chain prerouting { type nat hook prerouting; udp dport 30000-30100 redirect to :443 }")
				}
				return out, e
			}
			if e := m.healthyOnce(context.Background(), s); e == nil {
				t.Fatalf("accepted %s", mode)
			}
		})
	}
}
func TestLogsUsesManagedUnitsAndBoundedOpenRCTails(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			m, f := testManager(t, init)
			if init == "openrc" {
				path := m.systemPath("var", "log", "vpskit-core.log")
				if e := atomicWrite(path, []byte("log"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			f.fn = func(name string, args []string) ([]byte, error) { return []byte("record\n"), nil }
			text, e := m.Logs(context.Background())
			if e != nil || !strings.Contains(text, "record") {
				t.Fatalf("logs: %q %v", text, e)
			}
			if init == "systemd" && !f.contains("journalctl -u vpskit-core.service -u vpskit-web.service -u vpskit-renew.service --no-pager -n 100") {
				t.Fatal("wrong journal query")
			}
			if init == "openrc" && !f.contains("tail -n 100") {
				t.Fatal("unbounded/missing log query")
			}
		})
	}
}
func TestOpenRCMissingCronIsActionableAndWritesNothing(t *testing.T) {
	m, f := testManager(t, "openrc")
	f.fn = func(name string, args []string) ([]byte, error) {
		if name == "rc-service" && args[0] == "crond" {
			return []byte("stopped"), errors.New("not running")
		}
		return nil, nil
	}
	if e := m.Install(context.Background()); e == nil || !strings.Contains(e.Error(), "rc-service crond start") {
		t.Fatalf("missing actionable cron error %v", e)
	}
	if _, e := os.Stat(m.Paths.Etc); !os.IsNotExist(e) {
		t.Fatal("Install wrote before prerequisites passed")
	}
}
func TestServiceFilesLinuxPathsCanBeAuditedOnWindows(t *testing.T) {
	files, e := ServiceFiles(model.PathsAt(""), "systemd")
	if e != nil {
		t.Fatal(e)
	}
	text := string(files["/etc/systemd/system/vpskit-core.service"])
	if !strings.Contains(text, `ExecStart="/usr/local/lib/vpskit/sing-box" run -c "/etc/vpskit/server.json"`) {
		t.Fatalf("non-Linux service paths: %s", text)
	}
}
func TestDisableDoesNotStopServices(t *testing.T) {
	m, f := testManager(t, "systemd")
	if e := m.Disable(context.Background()); e != nil {
		t.Fatal(e)
	}
	if f.contains(" stop ") {
		t.Fatal("Disable stopped services")
	}
	for _, name := range m.enabledNames() {
		if !f.contains("systemctl disable " + unit(name)) {
			t.Errorf("did not disable %s", name)
		}
	}
}

func TestBootRecoveryGatePrecedesEveryDependent(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			files, e := ServiceFiles(p, init)
			if e != nil {
				t.Fatal(e)
			}
			var gate string
			if init == "systemd" {
				gate = string(files[systemPath(p, "etc", "systemd", "system", "vpskit-recover.service")])
				for _, need := range []string{"Type=oneshot", "RemainAfterExit=yes", " recover-boot", "Before=vpskit-core.service vpskit-web.service vpskit-hop.service", "WantedBy=multi-user.target"} {
					if !strings.Contains(gate, need) {
						t.Errorf("gate lacks %q", need)
					}
				}
				for _, name := range []string{"core", "web", "hop"} {
					unit := string(files[systemPath(p, "etc", "systemd", "system", "vpskit-"+name+".service")])
					if !strings.Contains(unit, "Requires=vpskit-recover.service") {
						t.Errorf("%s does not require recovery", name)
					}
					ordered := false
					for _, line := range strings.Split(unit, "\n") {
						if strings.HasPrefix(line, "After=") && strings.Contains(line, "vpskit-recover.service") {
							ordered = true
						}
					}
					if !ordered {
						t.Errorf("%s is not ordered after recovery", name)
					}
				}
			} else {
				gate = string(files[systemPath(p, "etc", "init.d", "vpskit-recover")])
				if !strings.Contains(gate, "before vpskit-core vpskit-web vpskit-hop") || !strings.Contains(gate, " recover-boot;") {
					t.Fatalf("invalid OpenRC recovery gate %s", gate)
				}
				for _, name := range []string{"core", "web", "hop"} {
					unit := string(files[systemPath(p, "etc", "init.d", "vpskit-"+name)])
					if !strings.Contains(unit, "need net vpskit-recover") {
						t.Errorf("%s lacks required recovery dependency", name)
					}
				}
			}
			if strings.Contains(gate, "hop-apply") || strings.Contains(gate, "restart") || strings.Contains(gate, "ExecStop") {
				t.Fatal("gate runs nested daemon actions")
			}
		})
	}
}
func TestRecoveryAlwaysEnabledEvenWithoutWebOrHop(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			m, f := testManager(t, init)
			s := testState(t)
			s.Nodes["reality"].Enabled = false
			s.Nodes["anytls"].Enabled = false
			s.Nodes["ws"].Enabled = false
			if e := m.Enable(context.Background(), s); e != nil {
				t.Fatal(e)
			}
			expected := "systemctl enable vpskit-recover.service"
			if init == "openrc" {
				expected = "rc-update add vpskit-recover default"
			}
			if !f.contains(expected) {
				t.Fatal("boot recovery was not enabled")
			}
			for _, c := range f.calls {
				if c[0] == m.Paths.Self || strings.Contains(strings.Join(c, " "), " start") {
					t.Fatal("Enable started services")
				}
			}
		})
	}
}
func TestRecoveryStateSnapshotsAndEnableRestoration(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			m, f := testManager(t, init)
			f.fn = func(name string, args []string) ([]byte, error) {
				if name == "systemctl" {
					if args[0] == "is-enabled" {
						return []byte("enabled"), nil
					}
					return []byte("active"), nil
				}
				if name == "rc-update" {
					return []byte("vpskit-recover | default\n"), nil
				}
				return nil, nil
			}
			active, e := m.Status(context.Background())
			if e != nil || !active["vpskit-recover"] {
				t.Fatalf("missing recovery active snapshot %v %v", active, e)
			}
			enabled, e := m.Enabled(context.Background())
			if e != nil || !enabled["vpskit-recover"] {
				t.Fatalf("missing recovery enable snapshot %v %v", enabled, e)
			}
			f.calls = nil
			if e = m.RestoreEnabled(context.Background(), map[string]bool{"vpskit-recover": true}); e != nil {
				t.Fatal(e)
			}
			if len(f.calls) != 1 {
				t.Fatalf("RestoreEnabled changed unrelated services %v", f.calls)
			}
			for _, c := range f.calls {
				for _, arg := range c {
					if arg == "start" || arg == "stop" || arg == "restart" {
						t.Fatal("recover-boot enabled restoration can deadlock on activation")
					}
				}
			}
		})
	}
}
func TestRestoreActiveKeepsRequiredRecoveryGateStable(t *testing.T) {
	m, f := testManager(t, "systemd")
	ctx := context.Background()
	s := testState(t)
	active := map[string]bool{"vpskit-recover": false, "vpskit-core": true, "vpskit-web": false, "vpskit-renew.timer": false}
	if e := m.RestoreActive(ctx, s, active); e != nil {
		t.Fatal(e)
	}
	if !f.contains("systemctl start vpskit-recover.service") || f.contains("systemctl stop vpskit-recover.service") {
		t.Fatal("required recovery gate was not preserved")
	}
	gate, core := -1, -1
	for i, c := range f.calls {
		key := strings.Join(c, " ")
		if key == "systemctl start vpskit-recover.service" {
			gate = i
		}
		if key == "systemctl start vpskit-core.service" {
			core = i
		}
	}
	if gate < 0 || core < gate {
		t.Fatal("restored core before its recovery gate")
	}
	f.calls = nil
	active["vpskit-core"] = false
	if e := m.RestoreActive(ctx, s, active); e != nil {
		t.Fatal(e)
	}
	if f.contains("systemctl stop vpskit-recover.service") {
		t.Fatal("rollback stopped the persistent boot gate")
	}
	f.calls = nil
	if e := m.Stop(ctx); e != nil {
		t.Fatal(e)
	}
	if f.contains("vpskit-recover") {
		t.Fatal("Apply Stop changes the persistent boot gate")
	}
}

func TestOpenRCRestoreStartsRecoveryBeforeCoreWithoutStoppingGate(t *testing.T) {
	m, f := testManager(t, "openrc")
	ctx := context.Background()
	s := testState(t)
	active := map[string]bool{"vpskit-recover": false, "vpskit-core": true, "vpskit-web": false}
	if e := m.RestoreActive(ctx, s, active); e != nil {
		t.Fatal(e)
	}
	gate, core := -1, -1
	for i, c := range f.calls {
		key := strings.Join(c, " ")
		if key == "rc-service vpskit-recover start" {
			gate = i
		}
		if key == "rc-service vpskit-core start" {
			core = i
		}
		if key == "rc-service vpskit-recover stop" {
			t.Fatal("rollback stopped required OpenRC gate")
		}
	}
	if gate < 0 || core < gate {
		t.Fatalf("OpenRC recovery startup order is wrong: %v", f.calls)
	}
	f.calls = nil
	active["vpskit-core"] = false
	if e := m.RestoreActive(ctx, s, active); e != nil {
		t.Fatal(e)
	}
	if f.contains("rc-service vpskit-recover stop") {
		t.Fatal("inactive snapshot stopped an OpenRC recovery gate")
	}
}
func TestFreshFailureDisablesRecoveryRegistrationWithoutStoppingIt(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			m, f := testManager(t, init)
			if e := m.RestoreEnabled(context.Background(), map[string]bool{"vpskit-recover": false}); e != nil {
				t.Fatal(e)
			}
			want := "systemctl disable vpskit-recover.service"
			if init == "openrc" {
				want = "rc-update del vpskit-recover default"
			}
			if !f.contains(want) || len(f.calls) != 1 {
				t.Fatalf("wrong fresh-failure registration restoration: %v", f.calls)
			}
		})
	}
}

func TestStaticBootDependenciesUseLockSafePostRecoveryGuards(t *testing.T) {
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			files, err := ServiceFiles(model.PathsAt(t.TempDir()), init)
			if err != nil {
				t.Fatal(err)
			}
			definitions := map[string]string{}
			for path, data := range files {
				definitions[strings.TrimSuffix(filepath.Base(path), ".service")] = string(data)
			}
			core, web, hop := definitions["vpskit-core"], definitions["vpskit-web"], definitions["vpskit-hop"]
			if init == "systemd" {
				if !strings.Contains(core, "Requires=vpskit-recover.service vpskit-web.service vpskit-hop.service") {
					t.Fatal("boot graph loses disabled optional services")
				}
				for _, guard := range []string{"ExecCondition=/bin/sh -c", " service-needed web", "exit 255", "false) exit 1"} {
					if !strings.Contains(web, guard) {
						t.Fatalf("web condition is not fail-closed: missing %q", guard)
					}
				}
			} else {
				if !strings.Contains(core, "need net vpskit-recover vpskit-web vpskit-hop") {
					t.Fatal("OpenRC boot graph loses disabled optional services")
				}
				for _, guard := range []string{" service-needed web", "|| return 1", "true) default_start", "false) return 0", "[ -s \"$pidfile\" ] || return 0"} {
					if !strings.Contains(web, guard) {
						t.Fatalf("OpenRC optional web does not safely no-op: missing %q", guard)
					}
				}
			}
			if !strings.Contains(hop, " hop-apply --boot") {
				t.Fatal("hop would reacquire Apply's management lock without its qualified activation bypass")
			}
		})
	}
}

func TestHealthChecksOnlyPreviouslyRunningServices(t *testing.T) {
	m, f := testManager(t, "systemd")
	s := testState(t)
	healthyRunner(t, m, f, s, false)
	normal := f.fn
	for _, want := range []string{"vpskit-core", "vpskit-web", ""} {
		active := map[string]bool{"vpskit-core": want == "vpskit-core", "vpskit-web": want == "vpskit-web"}
		f.fn = func(name string, args []string) ([]byte, error) {
			if name == "systemctl" && args[0] == "is-active" && args[1] != want+".service" {
				return []byte("inactive"), errors.New("stopped")
			}
			if name == "ss" && want == "" {
				t.Fatal("queried sockets for stopped services")
			}
			return normal(name, args)
		}
		if err := m.healthyActiveOnce(context.Background(), s, active); err != nil {
			t.Fatal(want, err)
		}
		active["vpskit-core"] = !active["vpskit-core"]
		if err := m.healthyActiveOnce(context.Background(), s, active); err == nil {
			t.Fatal("ignored active set mismatch")
		}
	}
}
