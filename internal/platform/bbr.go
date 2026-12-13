package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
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
		return m.bbrStatus(ctx, os.Stdout)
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
	if !savedExisted && confExisted {
		return errors.New("BBR configuration exists but original settings are missing; manual recovery is required")
	}
	if mode == "off" {
		if !savedExisted {
			return nil
		}
		current, err := m.readBBR(ctx)
		if err != nil {
			return err
		}
		if err = m.setBBR(ctx, previous); err != nil {
			return errors.Join(err, m.undoBBR(current))
		}
		if confExisted {
			if err = os.Remove(conf); err != nil {
				return errors.Join(err, m.undoBBR(current))
			}
		}
		return os.Remove(saved)
	}
	available, e := m.run(ctx, "sysctl", "-n", "net.ipv4.tcp_available_congestion_control")
	if e != nil {
		return e
	}
	if !slices.Contains(strings.Fields(string(available)), "bbr") {
		return errors.New("the running kernel does not offer BBR; load its tcp_bbr module manually if supported; bbr on does not install a kernel or reboot")
	}
	current, e := m.readBBR(ctx)
	if e != nil {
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
	if e = m.setBBR(ctx, map[string]string{bbrKeys[0]: "fq", bbrKeys[1]: "bbr"}); e != nil {
		// Roll back to values immediately before this attempt, while preserving the
		// first-ever original values for a later explicit off.
		rollback := m.undoBBR(current)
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

// Containers may expose TCP sysctls while hiding the host's default qdisc.
// Only status permits partial reads. Writes still require both original values.
type Congestion struct {
	Algorithm string `json:"algorithm"`
	Queue     string `json:"queue"`
	Available *bool  `json:"bbr_available"`
}

func (m *Manager) Congestion(ctx context.Context) (Congestion, error) {
	if err := m.guard(); err != nil {
		return Congestion{}, err
	}
	const unknown = "未知"
	values := make(map[string]string)
	var unavailable []error
	const list = "net.ipv4.tcp_available_congestion_control"
	for _, key := range []string{bbrKeys[0], bbrKeys[1], list} {
		data, err := m.run(ctx, "sysctl", "-n", key)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Congestion{}, err
		}
		v := strings.TrimSpace(string(data))
		if err != nil || v == "" {
			if err == nil {
				err = fmt.Errorf("内核参数 %s 为空", key)
			}
			unavailable = append(unavailable, err)
			values[key] = unknown
			continue
		}
		if key == list {
			v = fmt.Sprint(slices.Contains(strings.Fields(v), "bbr"))
		} else if !sysctlValue.MatchString(v) {
			return Congestion{}, fmt.Errorf("无法识别内核参数 %s 的值", key)
		}
		values[key] = v
	}
	if len(unavailable) == len(values) {
		return Congestion{}, errors.Join(unavailable...)
	}
	result := Congestion{Algorithm: values[bbrKeys[1]], Queue: values[bbrKeys[0]]}
	if values[list] != unknown {
		v := values[list] == "true"
		result.Available = &v
	}
	return result, nil
}
func (m *Manager) bbrStatus(ctx context.Context, out io.Writer) error {
	c, err := m.Congestion(ctx)
	if err != nil {
		return err
	}
	const unknown = "未知"
	availability := unknown
	if c.Available != nil {
		availability = fmt.Sprint(*c.Available)
	}
	_, savedErr := readRegular(filepath.Join(m.Paths.Etc, "bbr-previous.json"))
	if savedErr != nil && !os.IsNotExist(savedErr) {
		return savedErr
	}
	fmt.Fprintf(out, "TCP %s，默认队列 %s，BBR 可用 %s，GBOX 已保存原值 %t\n", c.Algorithm, c.Queue, availability, savedErr == nil)
	if c.Queue == unknown || c.Algorithm == unknown {
		fmt.Fprintln(out, "无法读取完整内核参数，GBOX 不会修改 BBR 设置。容器用户请在宿主机核对。")
	}
	fmt.Fprintln(out, "BBR 只作用于 TCP。HY2 使用 QUIC。")
	return nil
}

func (m *Manager) readBBR(ctx context.Context) (map[string]string, error) {
	current := map[string]string{}
	for _, key := range bbrKeys {
		out, err := m.run(ctx, "sysctl", "-n", key)
		if err != nil {
			return nil, err
		}
		current[key] = strings.TrimSpace(string(out))
	}
	return current, validateSysctls(current)
}
func (m *Manager) setBBR(ctx context.Context, values map[string]string) error {
	var errs []error
	for _, key := range bbrKeys {
		if _, err := m.run(ctx, "sysctl", "-w", key+"="+values[key]); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	live, err := m.readBBR(ctx)
	if err != nil {
		return err
	}
	for _, key := range bbrKeys {
		if live[key] != values[key] {
			return fmt.Errorf("内核回读与目标值不一致 %s", key)
		}
	}
	return nil
}
func (m *Manager) undoBBR(values map[string]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return m.setBBR(ctx, values)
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
