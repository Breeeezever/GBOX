package platform

import (
	"context"
	"errors"
	"os"
	"strings"
)

type KernelInfo struct {
	Release        string `json:"release"`
	HostManaged    bool   `json:"host_managed_or_unknown"`
	RebootRequired bool   `json:"reboot_flag_present"`
}

// RunningKernel deliberately avoids querying the package manager.
func (m *Manager) RunningKernel(ctx context.Context) (KernelInfo, error) {
	if err := m.guard(); err != nil {
		return KernelInfo{}, err
	}
	raw, err := m.run(ctx, "uname", "-r")
	if err != nil {
		return KernelInfo{}, err
	}
	r := strings.TrimSpace(string(raw))
	if r == "" || strings.ContainsAny(r, "\n\r") {
		return KernelInfo{}, errors.New("invalid kernel release")
	}
	_, err = os.Stat(m.systemPath("var", "run", "reboot-required"))
	return KernelInfo{Release: r, HostManaged: m.kernelBlock(ctx, r) != "", RebootRequired: err == nil}, nil
}

// RenewalScheduled checks the timer on systemd and both components of the
// daily job on OpenRC. Neither case proves the last renewal succeeded.
func (m *Manager) RenewalScheduled(ctx context.Context, active map[string]bool) *bool {
	if m.Init == "systemd" {
		v, ok := active["vpskit-renew.timer"]
		if !ok {
			return nil
		}
		return &v
	}
	if m.Init != "openrc" {
		return nil
	}
	info, err := os.Lstat(m.systemPath("etc", "periodic", "daily", "vpskit-renew"))
	if err != nil && !os.IsNotExist(err) {
		return nil
	}
	ok := err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
	if ok {
		out, err := m.service(ctx, "crond", "status")
		if err != nil && !inactive(out, err) {
			return nil
		}
		ok = err == nil
	}
	return &ok
}
