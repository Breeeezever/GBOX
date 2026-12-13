package platform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// Kernel transactions belong to the distro package manager. Never change the
// kernel family, execute remote scripts, remove old kernels or request a reboot.
func (m *Manager) Kernel(ctx context.Context, out io.Writer, upgrade, yes bool) error {
	if err := m.guard(); err != nil {
		return err
	}
	raw, err := m.run(ctx, "uname", "-r")
	if err != nil {
		return err
	}
	release := strings.TrimSpace(string(raw))
	fmt.Fprintln(out, "运行中内核", release)
	if _, err := os.Stat(m.systemPath("var", "run", "reboot-required")); err == nil {
		fmt.Fprintln(out, "系统已标记需要重启。")
	}
	if reason := m.kernelBlock(ctx, release); reason != "" {
		fmt.Fprintln(out, reason)
		if upgrade {
			return errors.New("拒绝修改宿主或无法确认归属的内核")
		}
		return nil
	}
	alpine := false
	if _, err := os.Stat(m.systemPath("etc", "alpine-release")); err == nil {
		alpine = true
	} else if !os.IsNotExist(err) {
		return err
	}
	pkg, err := m.kernelPackage(ctx, release, alpine)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "当前内核系列的软件包", pkg)
	if !upgrade {
		return nil
	}
	tool := "apt-get"
	args := []string{"--no-remove", "--only-upgrade", "install", pkg}
	if alpine {
		tool = "apk"
		args = []string{"upgrade", pkg}
	}
	if !yes {
		simulate := append([]string{"--simulate"}, args...)
		if alpine {
			simulate = []string{"upgrade", "--simulate", pkg}
		}
		plan, err := m.run(ctx, tool, simulate...)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, string(plan))
		fmt.Fprintln(out, "使用本地索引预览。追加 --yes 才会刷新索引并升级。不会自动重启。")
		return nil
	}
	if !alpine {
		args = append([]string{"-y"}, args...)
	}
	for _, argv := range [][]string{{"update"}, args} {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Do not kill dpkg in the middle of unpacking on the short service timeout.
		if m.Run != nil {
			bounded, cancel := context.WithTimeout(ctx, 30*time.Minute)
			_, err = m.Run(bounded, tool, argv...)
			cancel()
		} else {
			cmd := exec.Command(tool, argv...)
			cmd.Stdout = out
			cmd.Stderr = out
			cmd.Stdin = os.Stdin
			err = cmd.Run()
		}
		if err != nil {
			return fmt.Errorf("%s 操作失败，请检查发行版包管理器状态: %w", tool, err)
		}
	}
	fmt.Fprintln(out, "包管理器已完成。核对引导项与远程控制台后自行安排重启，再运行 kernel status 和 bbr status。")
	return nil
}

func (m *Manager) kernelBlock(ctx context.Context, release string) string {
	const guest = "该环境的内核可能由宿主管理，请在宿主侧处理。"
	if strings.Contains(strings.ToLower(release), "microsoft") || strings.Contains(strings.ToLower(release), "wsl") || os.Getenv("container") != "" {
		return guest
	}
	for _, path := range [][]string{{".dockerenv"}, {"run", ".containerenv"}, {"run", "systemd", "container"}, {"proc", "vz"}, {"dev", ".lxc"}} {
		if _, err := os.Lstat(m.systemPath(path...)); !os.IsNotExist(err) {
			return guest
		}
	}
	if m.Init == "systemd" {
		response, err := m.run(ctx, "systemd-detect-virt", "--container")
		if err == nil || strings.TrimSpace(string(response)) != "none" || ctx.Err() != nil {
			return guest
		}
	} else {
		body, err := os.ReadFile(m.systemPath("proc", "1", "cgroup"))
		if err != nil {
			return guest
		}
		for _, mark := range []string{"lxc", "docker", "kubepods", "libpod"} {
			if strings.Contains(strings.ToLower(string(body)), mark) {
				return guest
			}
		}
		if _, err := os.Stat(m.systemPath("boot", "vmlinuz-"+kernelFlavor(release))); err != nil {
			return guest
		}
	}
	return ""
}
func kernelFlavor(release string) string {
	for _, variant := range []string{"virt", "lts", "edge"} {
		if strings.HasSuffix(release, "-"+variant) {
			return variant
		}
	}
	return "unknown"
}
func (m *Manager) kernelPackage(ctx context.Context, release string, alpine bool) (string, error) {
	if alpine {
		kind := kernelFlavor(release)
		if kind != "unknown" {
			pkg := "linux-" + kind
			if _, err := m.run(ctx, "apk", "info", "-e", pkg); err == nil {
				return pkg, nil
			}
		}
	} else {
		data, err := m.run(ctx, "dpkg-query", "-W", "-f=${Package} ${db:Status-Status}\\n", "linux-image-*")
		if err != nil {
			return "", err
		}
		allowed := []string{"linux-image-amd64", "linux-image-arm64", "linux-image-cloud-amd64", "linux-image-cloud-arm64", "linux-image-generic", "linux-image-virtual", "linux-image-aws", "linux-image-azure", "linux-image-gcp", "linux-image-oracle", "linux-image-kvm", "linux-image-lowlatency"}
		var matches []string
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 || f[1] != "installed" || !slices.Contains(allowed, f[0]) {
				continue
			}
			flavor := strings.TrimPrefix(f[0], "linux-image-")
			if flavor == "virtual" {
				flavor = "generic"
			}
			if strings.HasSuffix(release, "-"+flavor) && !(strings.Contains(release, "-cloud-") && !strings.HasPrefix(flavor, "cloud-")) {
				matches = append(matches, f[0])
			}
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
	}
	return "", errors.New("未找到唯一匹配的已安装内核包，请用发行版工具检查自定义内核或 HWE 系列")
}
