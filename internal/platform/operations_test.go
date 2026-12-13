package platform

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKernelUpdateScopeAndGuards(t *testing.T) {
	t.Setenv("container", "")
	for _, tc := range []struct {
		scenario, release, pkg string
		apply, blocked         bool
	}{
		{"debian-preview", "6.1.0-29-amd64", "linux-image-amd64", false, false},
		{"cloud", "6.1.0-12-cloud-arm64", "linux-image-cloud-arm64", true, false},
		{"ubuntu", "6.8.0-55-generic", "linux-image-generic", true, false},
		{"alpine", "6.12.1-virt", "linux-virt", true, false},
		{"container", "6.1.0-29-amd64", "linux-image-amd64", true, true},
		{"wsl", "6.18.1-microsoft-standard-WSL2", "linux-image-amd64", true, true},
		{"ambiguous", "6.8.0-55-generic", "linux-image-generic", true, true},
		{"custom", "6.8.0-custom", "linux-image-amd64", true, true},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			m, f := testManager(t, "systemd")
			alpine := tc.scenario == "alpine"
			if alpine {
				m.Init = "openrc"
				for _, path := range []string{"etc/alpine-release", "proc/1/cgroup", "boot/vmlinuz-virt"} {
					p := m.systemPath(strings.Split(path, "/")...)
					if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte("0::/"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			f.fn = func(name string, args []string) ([]byte, error) {
				switch name {
				case "uname":
					return []byte(tc.release + "\n"), nil
				case "systemd-detect-virt":
					if tc.scenario == "container" {
						return []byte("lxc"), nil
					}
					return []byte("none\n"), errors.New("exit status 1")
				case "dpkg-query":
					list := tc.pkg + " installed\n"
					if tc.scenario == "ambiguous" {
						list += "linux-image-virtual installed\n"
					}
					return []byte(list), nil
				case "apk", "apt-get":
					return nil, nil
				default:
					t.Fatal("unexpected tool", name)
					return nil, nil
				}
			}
			err := m.Kernel(context.Background(), io.Discard, true, tc.apply)
			if (err != nil) != tc.blocked {
				t.Fatalf("%v %v", err, f.calls)
			}
			if tc.blocked {
				if f.contains("apt-get") || f.contains("apk upgrade") {
					t.Fatal("modified an unsupported host")
				}
				return
			}
			if !f.contains(tc.pkg) || f.contains("reboot") || f.contains("dist-upgrade") || f.contains("--simulate") == tc.apply || f.contains(" update") != tc.apply {
				t.Fatalf("wrong package actions %v", f.calls)
			}
		})
	}
}

func TestBBRReadbackAndOffRollback(t *testing.T) {
	m, f := testManager(t, "systemd")
	values := map[string]string{bbrKeys[0]: "fq_codel", bbrKeys[1]: "cubic"}
	ignore := true
	f.fn = func(name string, args []string) ([]byte, error) {
		if name == "sh" {
			return nil, nil
		}
		if args[0] == "-n" {
			if strings.Contains(args[1], "available") {
				return []byte("cubic bbr"), nil
			}
			return []byte(values[args[1]]), nil
		}
		key, value, _ := strings.Cut(args[1], "=")
		if !ignore || key != bbrKeys[1] {
			values[key] = value
		}
		return nil, nil
	}
	ctx := context.Background()
	if err := m.BBR(ctx, "on"); err == nil || values[bbrKeys[0]] != "fq_codel" {
		t.Fatal("ignored silently refused kernel write")
	}
	ignore = false
	if err := m.BBR(ctx, "on"); err != nil {
		t.Fatal(err)
	}
	ignore = true
	if err := m.BBR(ctx, "off"); err == nil || values[bbrKeys[0]] != "fq" || values[bbrKeys[1]] != "bbr" {
		t.Fatal("partial off not reversed")
	}
	if _, err := os.Stat(filepath.Join(m.Paths.Etc, "bbr-previous.json")); err != nil {
		t.Fatal(err)
	}
	ignore = false
	if err := m.BBR(ctx, "off"); err != nil {
		t.Fatal(err)
	}
}
func TestHopMultipleRangesMatchLiveRules(t *testing.T) {
	s := testState(t)
	h := s.Nodes["hy2"]
	h.Hop = "21000-21003,22001-22001,25000-25012"
	rules, err := HopRules(s)
	if err != nil {
		t.Fatal(err)
	}
	live := strings.ReplaceAll(rules, "counter ", "counter packets 2 bytes 512 ")
	if !matchesHopRules(live, h) || strings.Count(live, "udp dport") != 3 || !strings.Contains(live, "udp dport 22001 ") {
		t.Fatal(live)
	}
	if matchesHopRules(strings.Replace(live, ":443", ":4431", 1), h) || matchesHopRules(strings.Replace(live, "22001", "22002", 1), h) {
		t.Fatal("accepted stale table")
	}
}

func TestBBRStatusPartialVisibility(t *testing.T) {
	for _, tc := range []struct {
		name, queue, tcp, list, want string
		fail                         bool
	}{
		{"lxc", "", "cubic", "reno cubic bbr", "TCP cubic，默认队列 未知，BBR 可用 true", false},
		{"no-list", "fq", "bbr", "", "TCP bbr，默认队列 fq，BBR 可用 未知", false},
		{"no-bbr", "fq_codel", "cubic", "reno cubic", "BBR 可用 false", false},
		{"no-access", "", "", "", "", true},
		{"bad-value", "fq\nother", "bbr", "reno bbr", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, f := testManager(t, "openrc")
			f.fn = func(name string, args []string) ([]byte, error) {
				if name == "sh" {
					return nil, nil
				}
				if name != "sysctl" || len(args) != 2 || args[0] != "-n" {
					t.Fatalf("unexpected call %s %v", name, args)
				}
				v := map[string]string{bbrKeys[0]: tc.queue, bbrKeys[1]: tc.tcp, "net.ipv4.tcp_available_congestion_control": tc.list}[args[1]]
				if v == "" {
					return nil, errors.New("unknown key")
				}
				return []byte(v + "\n"), nil
			}
			var output strings.Builder
			err := m.bbrStatus(context.Background(), &output)
			if (err != nil) != tc.fail || !strings.Contains(output.String(), tc.want) {
				t.Fatalf("%v, %s", err, output.String())
			}
			if tc.name == "lxc" {
				if !strings.Contains(output.String(), "不会修改") || m.BBR(context.Background(), "on") == nil {
					t.Fatal("incomplete sysctl visibility should prevent writes")
				}
				for _, file := range []string{filepath.Join(m.Paths.Etc, "bbr-previous.json"), m.systemPath("etc", "sysctl.d", "90-vpskit-bbr.conf")} {
					if _, err := os.Stat(file); !os.IsNotExist(err) {
						t.Fatalf("unexpected file %s: %v", file, err)
					}
				}
			}
		})
	}
}
