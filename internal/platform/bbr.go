package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const bbrMarker = "# Managed by VPSKit\n"

var bbrKeys = []string{"net.core.default_qdisc", "net.ipv4.tcp_congestion_control"}
var sysctlValue = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (m *Manager) BBR(ctx context.Context, mode string) error {
	if mode != "on" && mode != "off" && mode != "status" {
		return fmt.Errorf("BBR mode must be on, off, or status")
	}
	if e := m.guard(); e != nil {
		return e
	}
	if e := m.require(ctx, "sysctl", "procps/sysctl"); e != nil {
		return e
	}
	if mode == "status" {
		out, e := m.run(ctx, "sysctl", "net.ipv4.tcp_congestion_control", "net.core.default_qdisc", "net.ipv4.tcp_available_congestion_control")
		if e == nil {
			fmt.Fprint(os.Stdout, string(out))
		}
		return e
	}
	saved := filepath.Join(m.Paths.Etc, "bbr-previous.json")
	conf := m.systemPath("etc", "sysctl.d", "90-vpskit-bbr.conf")
	oldConf, e := readRegular(conf)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	confExisted := e == nil
	if confExisted && !strings.HasPrefix(string(oldConf), bbrMarker) {
		return errors.New("BBR configuration path belongs to another tool; move it manually before retrying")
	}
	previous := map[string]string{}
	data, e := readRegular(saved)
	savedExisted := e == nil
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if savedExisted {
		if len(data) > 4096 {
			return errors.New("BBR saved values exceed size limit")
		}
		if e = json.Unmarshal(data, &previous); e != nil {
			return fmt.Errorf("invalid saved BBR values: %w", e)
		}
		if e = validateSysctls(previous); e != nil {
			return e
		}
	}
	restore := func(values map[string]string) error {
		var errs []error
		for _, key := range bbrKeys {
			if _, e := m.run(ctx, "sysctl", "-w", key+"="+values[key]); e != nil {
				errs = append(errs, e)
			}
		}
		return errors.Join(errs...)
	}
	if mode == "off" {
		if !savedExisted {
			if confExisted {
				return errors.New("BBR configuration exists but original settings are missing; manual recovery is required")
			}
			return nil
		}
		if e = restore(previous); e != nil {
			return fmt.Errorf("restore BBR values (saved recovery file retained): %w", e)
		}
		if confExisted {
			if e = os.Remove(conf); e != nil {
				return e
			}
		}
		return os.Remove(saved)
	}
	available, e := m.run(ctx, "sysctl", "-n", "net.ipv4.tcp_available_congestion_control")
	if e != nil {
		return e
	}
	found := false
	for _, value := range strings.Fields(string(available)) {
		if value == "bbr" {
			found = true
		}
	}
	if !found {
		return errors.New("the running kernel does not offer BBR; load its tcp_bbr module manually if supported; VPSKit will not install a kernel or reboot")
	}
	current := map[string]string{}
	for _, key := range bbrKeys {
		out, e := m.run(ctx, "sysctl", "-n", key)
		if e != nil {
			return e
		}
		current[key] = strings.TrimSpace(string(out))
	}
	if e = validateSysctls(current); e != nil {
		return e
	}
	if !savedExisted {
		encoded, e := json.Marshal(current)
		if e != nil {
			return e
		}
		if e = atomicWrite(saved, encoded, 0600); e != nil {
			return e
		}
	}
	content := bbrMarker + "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n"
	if e = atomicWrite(conf, []byte(content), 0644); e != nil {
		if !savedExisted {
			_ = os.Remove(saved)
		}
		return e
	}
	if e = restore(map[string]string{bbrKeys[0]: "fq", bbrKeys[1]: "bbr"}); e != nil {
		// Roll back to values immediately before this attempt, while preserving the
		// first-ever original values for a later explicit off.
		rollback := restore(current)
		var fileErr error
		if confExisted {
			fileErr = atomicWrite(conf, oldConf, 0644)
		} else {
			fileErr = os.Remove(conf)
		}
		if rollback == nil && fileErr == nil && !savedExisted {
			fileErr = os.Remove(saved)
		}
		return errors.Join(e, rollback, fileErr)
	}
	return nil
}
func validateSysctls(values map[string]string) error {
	if len(values) != len(bbrKeys) {
		return errors.New("saved BBR values must contain exactly the two owned sysctls")
	}
	for _, key := range bbrKeys {
		if !sysctlValue.MatchString(values[key]) {
			return fmt.Errorf("unsafe saved sysctl value for %s", key)
		}
	}
	return nil
}
func readRegular(name string) ([]byte, error) {
	st, e := os.Lstat(name)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("refuse non-regular managed file %s", name)
	}
	if st.Size() > 64*1024 {
		return nil, fmt.Errorf("managed file too large: %s", name)
	}
	return os.ReadFile(name)
}
