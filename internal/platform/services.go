package platform

import (
	"fmt"
	slashpath "path"
	"path/filepath"
	"strings"
	"vpskit/internal/model"
)

// ServiceFiles returns every managed service/scheduler file, with absolute paths,
// including the OpenRC periodic renewal script. It performs no I/O.
func ServiceFiles(p model.Paths, init string) (map[string][]byte, error) {
	if init != "systemd" && init != "openrc" {
		return nil, fmt.Errorf("unsupported init %q", init)
	}
	for _, path := range []string{p.Etc, p.Data, p.Lib, p.Self} {
		if (!filepath.IsAbs(path) && !slashpath.IsAbs(path)) || strings.ContainsAny(path, "\r\n\x00") {
			return nil, fmt.Errorf("service path must be absolute and contain no control characters: %q", path)
		}
	}
	corePath, configPath := p.Core(), p.Config()
	appliedPath := filepath.Join(p.Etc, "applied-state.json")
	if slashpath.IsAbs(p.Etc) {
		corePath = slashpath.Join(p.Lib, "sing-box")
		appliedPath = slashpath.Join(p.Etc, "applied-state.json")
		configPath = slashpath.Join(p.Etc, "server.json")
	}
	result := map[string][]byte{}
	if init == "systemd" {
		add := func(name, text string) { result[systemPath(p, "etc", "systemd", "system", name)] = []byte(text) }
		for _, name := range []string{"core", "web"} {
			wants := "network-online.target"
			requires := "vpskit-recover.service"
			condition := ""
			command := systemdQuote(p.Self) + " serve"
			if name == "core" {
				command = systemdQuote(corePath) + " run -c " + systemdQuote(configPath)
				// Enable/disable changes cannot rebuild an already queued boot graph.
				// Always queue both optional services, then decide after recovery.
				requires += " vpskit-web.service vpskit-hop.service"
			} else {
				// Exit 1 skips an unneeded service; query failures fail closed.
				probe := "needed=$(" + shellQuote(p.Self) + " service-needed web) || exit 255; case \"$needed\" in true) exit 0;; false) exit 1;; *) exit 255;; esac"
				condition = "ExecCondition=/bin/sh -c " + systemdQuote(probe) + "\n"
			}
			after := "network-online.target vpskit-recover.service"
			if name == "core" {
				after += " vpskit-web.service vpskit-hop.service"
			}
			add("vpskit-"+name+".service", fmt.Sprintf(`[Unit]
Description=VPSKit %s
Requires=%s
Wants=%s
After=%s
[Service]
Type=simple
%sExecStart=%s
Restart=on-failure
RestartSec=3
TimeoutStopSec=30
LimitNOFILE=65536
UMask=0077
[Install]
WantedBy=multi-user.target
`, name, requires, wants, after, condition, command))
		}
		add("vpskit-recover.service", fmt.Sprintf(`[Unit]
Description=VPSKit pending transaction boot recovery
Before=vpskit-core.service vpskit-web.service vpskit-hop.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s recover-boot
TimeoutStartSec=90
UMask=0077
[Install]
WantedBy=multi-user.target
`, systemdQuote(p.Self)))
		add("vpskit-hop.service", fmt.Sprintf(`[Unit]
Description=VPSKit isolated UDP hopping table
Requires=vpskit-recover.service
Wants=network-online.target
After=network-online.target nftables.service ufw.service vpskit-recover.service
Before=vpskit-core.service
[Service]
Type=oneshot
ExecStart=%s hop-apply --boot
TimeoutStartSec=90
[Install]
WantedBy=multi-user.target
`, systemdQuote(p.Self)))
		add("vpskit-renew.service", fmt.Sprintf(`[Unit]
Description=VPSKit certificate renewal
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=%s renew
TimeoutStartSec=600
UMask=0077
`, systemdQuote(p.Self)))
		add("vpskit-renew.timer", `[Unit]
Description=VPSKit daily certificate renewal
[Timer]
OnCalendar=daily
RandomizedDelaySec=3600
Persistent=true
Unit=vpskit-renew.service
[Install]
WantedBy=timers.target
`)
		return result, nil
	}
	for _, name := range []string{"core", "web"} {
		dependencies := ""
		start := ""
		command := p.Self
		args := "serve"
		if name == "core" {
			command = corePath
			args = "run -c " + shellQuote(configPath)
			dependencies = " vpskit-web vpskit-hop"
		} else {
			// A successful no-op is a started dependency in OpenRC. Do not
			// supervise a short-lived no-op executable and repeatedly respawn it.
			start = fmt.Sprintf(`
start() {
 needed=$(%s service-needed web) || return 1
 case "$needed" in
  true) default_start ;;
  false) return 0 ;;
  *) return 1 ;;
 esac
}
stop() {
 [ -s "$pidfile" ] || return 0
 default_stop
}
`, shellQuote(p.Self))
		}
		log := systemPath(p, "var", "log", "vpskit-"+name+".log")
		// OpenRC expands command_args before shell evaluation; its outer quote must
		// preserve inner quoting for paths containing spaces or shell metacharacters.
		text := fmt.Sprintf(`#!/sbin/openrc-run
# Requires a real OpenRC host and a net provider (Alpine: networking).
description='VPSKit %s'
supervisor=supervise-daemon
command=%s
command_args=%s
pidfile='/run/vpskit-%s.pid'
output_log=%s
error_log=%s
respawn_delay=3
respawn_max=5
respawn_period=60
command_user='root:root'
depend() {
 need net vpskit-recover%s
 after firewall vpskit-hop
}
%s`, name, shellQuote(command), shellQuote(args), name, shellQuote(log), shellQuote(log), dependencies, start)
		result[systemPath(p, "etc", "init.d", "vpskit-"+name)] = []byte(text)
	}
	result[systemPath(p, "etc", "init.d", "vpskit-recover")] = []byte(fmt.Sprintf(`#!/sbin/openrc-run
description='VPSKit pending transaction boot recovery'
depend() { before vpskit-core vpskit-web vpskit-hop; }
start() { %s recover-boot; }
`, shellQuote(p.Self)))
	result[systemPath(p, "etc", "init.d", "vpskit-hop")] = []byte(fmt.Sprintf(`#!/sbin/openrc-run
description='VPSKit isolated UDP hopping table'
depend() { need net vpskit-recover; after firewall; before vpskit-core; }
start() { %s hop-apply --boot; }
`, shellQuote(p.Self)))
	// Periodic daily is provided by Alpine's cron service; no package manager or
	// global cron configuration is touched. The prerequisite is checked by Install.
	result[systemPath(p, "etc", "periodic", "daily", "vpskit-renew")] = []byte(fmt.Sprintf("#!/bin/sh\numask 077\n[ -f %s ] || exit 0\nexec %s renew >> %s 2>&1\n", shellQuote(appliedPath), shellQuote(p.Self), shellQuote(systemPath(p, "var", "log", "vpskit-renew.log"))))
	result[systemPath(p, "etc", "periodic", "hourly", "vpskit-logs")] = []byte(fmt.Sprintf(`#!/bin/sh
# Keep one bounded archive per log; copy/truncate preserves supervise-daemon FDs.
umask 077
for log in %s %s %s; do
 [ ! -L "$log" ] || exit 1
 [ -f "$log" ] || continue
 bytes=$(wc -c < "$log") || exit 1
 [ "$bytes" -ge 2097152 ] || continue
 copy=$(mktemp "$log.XXXXXX") || exit 1
 if tail -c 2097152 "$log" > "$copy" && mv -f "$copy" "$log.1"; then
  : > "$log" || exit 1
 else
  rm -f "$copy"
  exit 1
 fi
done
`, shellQuote(systemPath(p, "var", "log", "vpskit-core.log")), shellQuote(systemPath(p, "var", "log", "vpskit-web.log")), shellQuote(systemPath(p, "var", "log", "vpskit-renew.log"))))
	return result, nil
}
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
func systemdQuote(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "%", "%%", "$", "$$")
	return "\"" + r.Replace(s) + "\""
}
