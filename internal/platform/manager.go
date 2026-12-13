// Package platform manages only VPSKit-owned Linux resources. A supplied Runner
// is the explicit test seam; the default runner refuses non-Linux mutations.
package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	slashpath "path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"vpskit/internal/model"
)

type Runner func(context.Context, string, ...string) ([]byte, error)
type Manager struct {
	Paths model.Paths
	Run   Runner
	Init  string
}

// DetectInit is deliberately read-only and never invokes a command.
func DetectInit() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if st, e := os.Stat("/run/systemd/system"); e == nil && st.IsDir() {
		return "systemd"
	}
	if _, e := os.Stat("/run/openrc"); e == nil {
		return "openrc"
	}
	return ""
}
func New(p model.Paths) *Manager { return &Manager{Paths: p, Init: DetectInit()} }
func (m *Manager) guard() error {
	if m.Run == nil {
		if runtime.GOOS != "linux" {
			return fmt.Errorf("platform management requires Linux (found %s)", runtime.GOOS)
		}
		if os.Geteuid() != 0 {
			return errors.New("platform management requires root; rerun with sudo")
		}
	}
	if m.Init == "" {
		m.Init = DetectInit()
	}
	if m.Init != "systemd" && m.Init != "openrc" {
		return errors.New("unsupported init: boot Linux with systemd or OpenRC; ordinary containers are unsupported")
	}
	return nil
}
func (m *Manager) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	bounded, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var out []byte
	var err error
	if m.Run != nil {
		out, err = m.Run(bounded, name, args...)
	} else {
		out, err = exec.CommandContext(bounded, name, args...).CombinedOutput()
	}
	if bounded.Err() != nil {
		return out, fmt.Errorf("%s: %w", name, bounded.Err())
	}
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}
func (m *Manager) service(ctx context.Context, name, action string) ([]byte, error) {
	if m.Init == "openrc" {
		return m.run(ctx, "rc-service", name, action)
	}
	return m.run(ctx, "systemctl", action, name+".service")
}
func (m *Manager) require(ctx context.Context, name, hint string) error {
	// command is a shell builtin; names are fixed by this package, never user data.
	if _, e := m.run(ctx, "sh", "-c", "command -v "+name+" >/dev/null 2>&1"); e != nil {
		return fmt.Errorf("missing prerequisite %s; install %s using your distribution tools, then retry: %w", name, hint, e)
	}
	return nil
}
func (m *Manager) prereqs(ctx context.Context) error {
	if e := m.guard(); e != nil {
		return e
	}
	if m.Init == "systemd" {
		return m.require(ctx, "systemctl", "systemd")
	}
	for _, n := range []string{"rc-service", "rc-update", "supervise-daemon", "crond"} {
		hint := "OpenRC"
		if n == "crond" {
			hint = "BusyBox crond or a cron daemon providing Alpine /etc/periodic scheduling"
		}
		if e := m.require(ctx, n, hint); e != nil {
			return e
		}
	}
	if _, e := m.run(ctx, "rc-service", "crond", "status"); e != nil {
		return fmt.Errorf("OpenRC renewal requires running crond; run rc-update add crond default and rc-service crond start, then retry: %w", e)
	}
	return nil
}

// Install does not enable or start anything: the caller owns the transaction.
func (m *Manager) Install(ctx context.Context) error {
	if e := m.prereqs(ctx); e != nil {
		return e
	}
	files, e := ServiceFiles(m.Paths, m.Init)
	if e != nil {
		return e
	}
	names := sortedKeys(files)
	for _, name := range names {
		mode := os.FileMode(0644)
		if m.Init == "openrc" {
			mode = 0755
		}
		if e = atomicWrite(name, files[name], mode); e != nil {
			return e
		}
	}
	return m.Reload(ctx)
}
func (m *Manager) Reload(ctx context.Context) error {
	if e := m.guard(); e != nil {
		return e
	}
	if m.Init == "systemd" {
		_, e := m.run(ctx, "systemctl", "daemon-reload")
		return e
	}
	return nil
}

// Status includes the persistent recovery gate, steady services and scheduler. The boot-only hop
// oneshot has no RemainAfterExit and never needs synchronous activation.
func (m *Manager) Status(ctx context.Context) (map[string]bool, error) {
	if e := m.guard(); e != nil {
		return nil, e
	}
	result := map[string]bool{}
	for _, name := range []string{"vpskit-core", "vpskit-web", "vpskit-recover"} {
		if m.Init == "systemd" {
			out, e := m.run(ctx, "systemctl", "is-active", name+".service")
			if e != nil && !inactive(out, e) {
				return nil, e
			}
			result[name] = e == nil && strings.TrimSpace(string(out)) == "active"
		} else {
			out, e := m.service(ctx, name, "status")
			if e != nil && !inactive(out, e) {
				return nil, e
			}
			result[name] = e == nil
		}
	}
	if m.Init == "systemd" {
		out, e := m.run(ctx, "systemctl", "is-active", "vpskit-renew.timer")
		if e != nil && !inactive(out, e) {
			return nil, e
		}
		result["vpskit-renew.timer"] = e == nil && strings.TrimSpace(string(out)) == "active"
	}
	return result, nil
}

// inactive recognizes missing/stopped units, never a broken service manager.
func inactive(out []byte, err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	text := strings.ToLower(strings.TrimSpace(string(out)))
	for _, bad := range []string{"permission denied", "operation not permitted", "failed to connect", "access denied", "connection refused"} {
		if strings.Contains(text, bad) {
			return false
		}
	}
	switch text {
	case "inactive", "failed", "unknown", "not-found", "disabled", "masked":
		return true
	}
	for _, phrase := range []string{"not found", "not loaded", "does not exist", "could not be found", "stopped", "crashed", "is not in the runlevel", "not in runlevel"} {
		if strings.Contains(text, phrase) {
			return true
		}
	}
	if strings.Contains(text, "no such file") && (strings.Contains(text, "unit") || strings.Contains(text, "service")) {
		return true
	}
	var exit *exec.ExitError
	return errors.As(err, &exit) && (exit.ExitCode() == 3 || exit.ExitCode() == 4)
}
func (m *Manager) enabledNames() []string {
	names := []string{"vpskit-recover", "vpskit-core", "vpskit-web", "vpskit-hop"}
	if m.Init == "systemd" {
		names = append(names, "vpskit-renew.timer")
	}
	return names
}
func unit(name string) string {
	if strings.HasSuffix(name, ".timer") {
		return name
	}
	return name + ".service"
}
func (m *Manager) Enabled(ctx context.Context) (map[string]bool, error) {
	if e := m.guard(); e != nil {
		return nil, e
	}
	result := map[string]bool{}
	if m.Init == "openrc" {
		out, e := m.run(ctx, "rc-update", "show", "default")
		if e != nil {
			return nil, e
		}
		for _, name := range m.enabledNames() {
			result[name] = false
			for _, line := range strings.Split(string(out), "\n") {
				f := strings.Fields(line)
				if len(f) > 0 && f[0] == name {
					result[name] = true
				}
			}
		}
		return result, nil
	}
	for _, name := range m.enabledNames() {
		out, e := m.run(ctx, "systemctl", "is-enabled", unit(name))
		v := strings.TrimSpace(string(out))
		if e != nil && !inactive(out, e) && v != "disabled" && v != "masked" && v != "static" && v != "indirect" {
			return nil, e
		}
		result[name] = e == nil && (v == "enabled" || v == "enabled-runtime")
	}
	return result, nil
}
func (m *Manager) RestoreEnabled(ctx context.Context, previous map[string]bool) error {
	if e := m.guard(); e != nil {
		return e
	}
	var errs []error
	for _, name := range m.enabledNames() {
		want, ok := previous[name]
		if !ok {
			continue
		}
		var out []byte
		var e error
		if m.Init == "systemd" {
			action := "disable"
			if want {
				action = "enable"
			}
			out, e = m.run(ctx, "systemctl", action, unit(name))
		} else {
			action := "del"
			if want {
				action = "add"
			}
			out, e = m.run(ctx, "rc-update", action, name, "default")
		}
		if e != nil && (want || !inactive(out, e)) {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}
func (m *Manager) Enable(ctx context.Context, s *model.State) error {
	if s == nil {
		return errors.New("nil state")
	}
	if e := m.guard(); e != nil {
		return e
	}
	desired := map[string]bool{"vpskit-recover": true, "vpskit-core": true, "vpskit-web": model.NeedsWeb(s), "vpskit-hop": hasHop(s)}
	if m.Init == "systemd" {
		desired["vpskit-renew.timer"] = true
	}
	return m.RestoreEnabled(ctx, desired)
}
func (m *Manager) Start(ctx context.Context, s *model.State) error {
	if s == nil {
		return errors.New("nil state")
	}
	if e := m.guard(); e != nil {
		return e
	}
	if e := m.Hop(ctx, s); e != nil {
		return e
	}
	return m.StartPrepared(ctx, s)
}

// StartPrepared is used when the engine already installed the hop rules.
func (m *Manager) StartPrepared(ctx context.Context, s *model.State) error {
	if s == nil {
		return errors.New("nil state")
	}
	if e := m.guard(); e != nil {
		return e
	}
	if e := m.resetFailures(ctx); e != nil {
		return e
	}
	if model.NeedsWeb(s) {
		if _, e := m.service(ctx, "vpskit-web", "restart"); e != nil {
			return e
		}
	} else {
		if out, e := m.service(ctx, "vpskit-web", "stop"); e != nil && !inactive(out, e) {
			return e
		}
	}
	if _, e := m.service(ctx, "vpskit-core", "restart"); e != nil {
		return e
	}
	if m.Init == "systemd" {
		_, e := m.run(ctx, "systemctl", "start", "vpskit-renew.timer")
		return e
	}
	return nil
}
func (m *Manager) Stop(ctx context.Context) error {
	if e := m.guard(); e != nil {
		return e
	}
	var errs []error
	if m.Init == "systemd" {
		for _, name := range []string{"vpskit-renew.timer"} {
			out, e := m.run(ctx, "systemctl", "stop", name)
			if e != nil && !inactive(out, e) {
				errs = append(errs, e)
			}
		}
	}
	for _, name := range []string{"vpskit-core", "vpskit-web"} {
		out, e := m.service(ctx, name, "stop")
		if e != nil && !inactive(out, e) {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}
func (m *Manager) RestoreActive(ctx context.Context, s *model.State, active map[string]bool) error {
	if e := m.guard(); e != nil {
		return e
	}
	if active["vpskit-core"] || active["vpskit-web"] {
		if e := m.Hop(ctx, s); e != nil {
			return e
		}
	} else if e := m.ClearHop(ctx); e != nil {
		return e
	}
	return m.RestorePrepared(ctx, s, active)
}

// RestorePrepared is called after the engine has restored the old hop rules.
func (m *Manager) RestorePrepared(ctx context.Context, _ *model.State, active map[string]bool) error {
	if e := m.guard(); e != nil {
		return e
	}
	if e := m.resetFailures(ctx); e != nil {
		return e
	}
	var errs []error
	// Keep the gate active whenever restored dependents require it, including
	// journals from older versions. recover-boot must not call RestoreActive.
	gateRequired := active["vpskit-recover"] || active["vpskit-core"] || active["vpskit-web"]
	if gateRequired {
		if _, e := m.service(ctx, "vpskit-recover", "start"); e != nil {
			return errors.Join(append(errs, e)...)
		}
	}
	for _, name := range []string{"vpskit-web", "vpskit-core", "vpskit-renew.timer"} {
		want, ok := active[name]
		if !ok {
			continue
		}
		action := "stop"
		if want {
			action = "start"
		}
		var out []byte
		var e error
		if strings.HasSuffix(name, ".timer") {
			if m.Init != "systemd" {
				continue
			}
			out, e = m.run(ctx, "systemctl", action, name)
		} else {
			out, e = m.service(ctx, name, action)
		}
		if e != nil && (want || !inactive(out, e)) {
			errs = append(errs, e)
		}
	}
	// Keep the boot gate active during rollback: stopping a required unit can
	// propagate a stop to restored dependents. RestoreEnabled handles registration.
	return errors.Join(errs...)
}

// Explicit activation/rollback must be able to recover from systemd's start
// limit. Reset only our units, including dependencies that a failed candidate
// may have exhausted. Automatic daemon restarts retain their normal limit.
func (m *Manager) resetFailures(ctx context.Context) error {
	if m.Init != "systemd" {
		return nil
	}
	for _, name := range []string{"vpskit-recover", "vpskit-web", "vpskit-hop", "vpskit-core"} {
		out, err := m.run(ctx, "systemctl", "reset-failed", unit(name))
		if err != nil && !inactive(out, err) {
			return err
		}
	}
	return nil
}

// Healthy waits for service startup and the expected owned sockets. The total
// retry budget is ten seconds and parent cancellation interrupts every wait.
func (m *Manager) Healthy(ctx context.Context, s *model.State) error {
	return m.HealthyActive(ctx, s, nil)
}

// HealthyActive verifies the previous active set without starting or requiring
// services which were stopped by the operator. A nil set is normal activation.
func (m *Manager) HealthyActive(ctx context.Context, s *model.State, active map[string]bool) error {
	if s == nil {
		return errors.New("nil state")
	}
	if e := m.guard(); e != nil {
		return e
	}
	if _, e := HopRules(s); e != nil {
		return e
	}
	ready, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var last error
	for {
		if e := m.healthyActiveOnce(ready, s, active); e == nil {
			return nil
		} else {
			last = e
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ready.Done():
			timer.Stop()
			return fmt.Errorf("VPSKit services did not become ready: %w", errors.Join(last, ready.Err()))
		case <-timer.C:
		}
	}
}
func (m *Manager) healthyOnce(ctx context.Context, s *model.State) error {
	return m.healthyActiveOnce(ctx, s, nil)
}
func (m *Manager) healthyActiveOnce(ctx context.Context, s *model.State, active map[string]bool) error {
	if s == nil {
		return errors.New("nil state")
	}
	status, e := m.Status(ctx)
	if e != nil {
		return e
	}
	if active == nil {
		active = map[string]bool{"vpskit-core": true}
		if model.NeedsWeb(s) {
			active["vpskit-web"] = true
		}
	}
	for _, name := range []string{"vpskit-core", "vpskit-web", "vpskit-renew.timer"} {
		if want, ok := active[name]; ok && status[name] != want {
			return fmt.Errorf("%s active=%t, expected %t; inspect vpskit logs", name, status[name], want)
		}
	}
	if !active["vpskit-core"] && !active["vpskit-web"] {
		return nil
	}
	listeners, e := m.listeners(ctx)
	if e != nil {
		return e
	}
	for _, p := range model.Ports(s, true) {
		if p.Purpose == "hy2-hop" {
			continue
		}
		expected := "vpskit-core"
		if p.Purpose == "ws" || p.Purpose == "fallback" || p.Purpose == "subscription" {
			expected = "vpskit-web"
		}
		if !active[expected] {
			continue
		}
		found := false
		for _, l := range listeners {
			if l.protocol == p.Protocol && l.port == p.Number && m.ownedBy(ctx, l, expected) && bindingMatches(l, p.Purpose) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s %d (%s) is not listening under a VPSKit service", p.Protocol, p.Number, p.Purpose)
		}
	}
	if active["vpskit-core"] && hasHop(s) {
		out, e := m.run(ctx, "nft", "list", "table", "inet", "vpskit")
		if e != nil {
			return e
		}
		h := s.Nodes["hy2"]
		if !matchesHopRules(string(out), h) {
			return errors.New("VPSKit hop table does not match the configured redirect")
		}
	}
	return nil
}
func (m *Manager) Logs(ctx context.Context) (string, error) {
	if e := m.guard(); e != nil {
		return "", e
	}
	if m.Init == "systemd" {
		out, e := m.run(ctx, "journalctl", "-u", "vpskit-core.service", "-u", "vpskit-web.service", "-u", "vpskit-renew.service", "--no-pager", "-n", "100")
		return string(out), e
	}
	var b strings.Builder
	for _, name := range []string{"core", "web", "renew"} {
		path := m.systemPath("var", "log", "vpskit-"+name+".log")
		if _, e := os.Stat(path); os.IsNotExist(e) {
			continue
		}
		out, e := m.run(ctx, "tail", "-n", "100", path)
		if e != nil {
			return b.String(), e
		}
		fmt.Fprintf(&b, "%s:\n%s\n", name, out)
	}
	return b.String(), nil
}
func (m *Manager) Uninstall(ctx context.Context) error {
	if e := m.guard(); e != nil {
		return e
	}
	if e := m.Stop(ctx); e != nil {
		return e
	}
	// Only explicit uninstall stops a running renewal. Apply and rollback may
	// themselves be called by that service and must never stop their own process.
	if m.Init == "systemd" {
		out, e := m.run(ctx, "systemctl", "stop", "vpskit-renew.service")
		if e != nil && !inactive(out, e) {
			return e
		}
	}
	// Only uninstall stops the boot gate, after all its dependents are stopped.
	if out, e := m.service(ctx, "vpskit-recover", "stop"); e != nil && !inactive(out, e) {
		return e
	}
	desired := map[string]bool{}
	for _, n := range m.enabledNames() {
		desired[n] = false
	}
	if e := m.RestoreEnabled(ctx, desired); e != nil {
		return e
	}
	if e := m.ClearHop(ctx); e != nil {
		return e
	}
	if _, e := os.Stat(filepath.Join(m.Paths.Etc, "bbr-previous.json")); e == nil {
		if e = m.BBR(ctx, "off"); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	files, e := ServiceFiles(m.Paths, m.Init)
	if e != nil {
		return e
	}
	for _, name := range sortedKeys(files) {
		if e = os.Remove(name); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	return m.Reload(ctx)
}
func (m *Manager) systemPath(parts ...string) string { return systemPath(m.Paths, parts...) }
func systemPath(p model.Paths, parts ...string) string {
	if slashpath.IsAbs(p.Etc) {
		return slashpath.Join(append([]string{slashpath.Dir(slashpath.Dir(p.Etc))}, parts...)...)
	}
	base := filepath.Dir(filepath.Dir(filepath.Clean(p.Etc)))
	return filepath.Join(append([]string{base}, parts...)...)
}
func sortedKeys[M ~map[string]V, V any](m M) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
func atomicWrite(name string, data []byte, mode os.FileMode) error {
	if e := os.MkdirAll(filepath.Dir(name), 0755); e != nil {
		return e
	}
	if st, e := os.Lstat(name); e == nil && (!st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("refuse non-regular managed file %s", name)
	} else if e != nil && !os.IsNotExist(e) {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(name), ".vpskit-*")
	if e != nil {
		return e
	}
	temp := f.Name()
	defer os.Remove(temp)
	if e = f.Chmod(mode); e != nil {
		f.Close()
		return e
	}
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(temp, name); e != nil {
		return e
	}
	if runtime.GOOS != "windows" {
		dir, e := os.Open(filepath.Dir(name))
		if e != nil {
			return e
		}
		defer dir.Close()
		return dir.Sync()
	}
	return nil
}

// Disable removes only VPSKit boot registrations; it does not stop daemons.
func (m *Manager) Disable(ctx context.Context) error {
	if e := m.guard(); e != nil {
		return e
	}
	states := map[string]bool{}
	for _, n := range m.enabledNames() {
		states[n] = false
	}
	return m.RestoreEnabled(ctx, states)
}
