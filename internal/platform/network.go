package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vpskit/internal/model"
)

type listener struct {
	protocol string
	port     int
	pids     []string
	line     string
	address  string
}

var pidPattern = regexp.MustCompile(`pid=([0-9]+)`)

func (m *Manager) listeners(ctx context.Context) ([]listener, error) {
	out, e := m.run(ctx, "ss", "-H", "-lntup")
	if e != nil {
		return nil, fmt.Errorf("cannot inspect listeners; install iproute2 (ss) and run as root: %w", e)
	}
	var result []listener
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			return nil, fmt.Errorf("unrecognized ss listener output: %s", line)
		}
		proto := f[0]
		if proto != "tcp" && proto != "udp" {
			continue
		}
		local := f[4]
		colon := strings.LastIndexByte(local, ':')
		if colon < 0 {
			return nil, fmt.Errorf("cannot parse listener address %q", local)
		}
		port, e := strconv.Atoi(local[colon+1:])
		if e != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("cannot parse listener port %q", local)
		}
		l := listener{protocol: proto, port: port, line: line, address: strings.Trim(local[:colon], "[]")}
		for _, match := range pidPattern.FindAllStringSubmatch(line, -1) {
			l.pids = append(l.pids, match[1])
		}
		result = append(result, l)
	}
	return result, nil
}

// A process name alone is never ownership. Both executable and the service's
// systemd cgroup (or OpenRC supervisor PID relationship) must match.
func (m *Manager) owned(ctx context.Context, l listener) bool { return m.ownedBy(ctx, l, "") }
func (m *Manager) ownedBy(ctx context.Context, l listener, expected string) bool {
	if len(l.pids) == 0 {
		return false
	}
	for _, pid := range l.pids {
		exe, e := m.run(ctx, "readlink", "/proc/"+pid+"/exe")
		if e != nil {
			return false
		}
		// Atomic candidate replacement leaves the still-running original inode
		// marked deleted until restart, including after a validation rollback.
		// Service cgroup/supervisor checks below still establish ownership.
		path := strings.TrimSuffix(strings.TrimSpace(string(exe)), " (deleted)")
		name := ""
		if path == m.Paths.Core() {
			name = "vpskit-core"
		} else if path == m.Paths.Self {
			name = "vpskit-web"
		} else {
			return false
		}
		if expected != "" && name != expected {
			return false
		}
		if m.Init == "systemd" {
			data, e := m.run(ctx, "cat", "/proc/"+pid+"/cgroup")
			if e != nil {
				return false
			}
			found := false
			for _, line := range strings.Split(string(data), "\n") {
				parts := strings.SplitN(line, ":", 3)
				if len(parts) != 3 {
					continue
				}
				for _, segment := range strings.Split(parts[2], "/") {
					if segment == name+".service" {
						found = true
					}
				}
			}
			if !found {
				return false
			}
		} else {
			data, e := m.run(ctx, "cat", "/run/"+name+".pid")
			if e != nil {
				return false
			}
			supervisor := strings.TrimSpace(string(data))
			if _, e = strconv.Atoi(supervisor); e != nil {
				return false
			}
			if supervisor != pid {
				data, e = m.run(ctx, "cat", "/proc/"+pid+"/status")
				if e != nil {
					return false
				}
				found := false
				for _, line := range strings.Split(string(data), "\n") {
					f := strings.Fields(line)
					if len(f) == 2 && f[0] == "PPid:" && f[1] == supervisor {
						found = true
					}
				}
				if !found {
					return false
				}
			}
		}
	}
	return true
}
func (m *Manager) Preflight(ctx context.Context, s *model.State) error {
	if s == nil {
		return errors.New("nil state")
	}
	if e := m.prereqs(ctx); e != nil {
		return e
	}
	if _, e := HopRules(s); e != nil {
		return e
	}
	if hasHop(s) {
		if e := m.require(ctx, "nft", "nftables"); e != nil {
			return e
		}
	}
	list, e := m.listeners(ctx)
	if e != nil {
		return e
	}
	var ranges []model.PortRange
	if hasHop(s) {
		parsed, err := model.HopRanges(s.Nodes["hy2"].Hop)
		if err != nil {
			return err
		}
		ranges = parsed
	}
	wanted := map[string]map[int]bool{"tcp": {}, "udp": {}}
	for _, p := range model.Listeners(s, true) {
		wanted[p.Protocol][p.Number] = true
	}
	for _, l := range list {
		conflict := wanted[l.protocol][l.port]
		if !conflict && l.protocol == "udp" {
			for _, r := range ranges {
				if l.port >= r.Start && l.port <= r.End {
					conflict = true
					break
				}
			}
		}
		if conflict && !m.owned(ctx, l) {
			return fmt.Errorf("%s port %d is occupied by a listener outside VPSKit services; change the configured port or stop its owner manually: %s", l.protocol, l.port, l.line)
		}
	}
	return m.loopGuard(ctx, s)
}
func (m *Manager) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return []net.IP{ip}, nil
	}
	if strings.EqualFold(host, "localhost") {
		return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, nil
	}
	if strings.TrimSpace(host) == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n\x00") {
		return nil, fmt.Errorf("invalid target host %q", host)
	}
	// Real resolution uses Go's resolver: musl/BusyBox need not support the
	// glibc-specific ahosts database. An injected Runner retains the command seam
	// so tests never perform DNS requests against the host or network.
	if m.Run == nil {
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		resolver := &net.Resolver{PreferGo: true}
		addresses, e := resolver.LookupIPAddr(bounded, host)
		if e != nil {
			return nil, fmt.Errorf("resolve target %s: %w", host, e)
		}
		ips := make([]net.IP, 0, len(addresses))
		for _, address := range addresses {
			if address.IP != nil {
				ips = append(ips, address.IP)
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("target %s has no resolved IP addresses", host)
		}
		return ips, nil
	}
	out, e := m.run(ctx, "getent", "ahosts", host)
	if e != nil {
		return nil, fmt.Errorf("resolve %s using injected Runner: %w", host, e)
	}
	var ips []net.IP
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 {
			if ip := net.ParseIP(f[0]); ip != nil {
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("target %s has no resolved IP addresses", host)
	}
	return ips, nil
}
func (m *Manager) loopGuard(ctx context.Context, s *model.State) error {
	var targets []model.Target
	for _, kind := range []string{"reality", "anytls"} {
		if n := s.Nodes[kind]; n != nil && n.Enabled {
			t := model.EffectiveTarget(s, kind)
			if t.Mode != "self" {
				targets = append(targets, t)
			}
		}
	}
	if len(targets) == 0 {
		return nil
	}
	// Include every local interface, rather than only the advertised address.
	out, e := m.run(ctx, "ip", "-j", "address", "show")
	if e != nil {
		return fmt.Errorf("loop guard requires iproute2 (ip): %w", e)
	}
	var interfaces []struct {
		AddrInfo []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if e = json.Unmarshal(out, &interfaces); e != nil {
		return fmt.Errorf("parse local interface addresses: %w", e)
	}
	var local []net.IP
	for _, i := range interfaces {
		for _, a := range i.AddrInfo {
			if ip := net.ParseIP(a.Local); ip != nil {
				local = append(local, ip)
			}
		}
	}
	var public []net.IP
	if s.Server != "" {
		ips, e := m.resolve(ctx, s.Server)
		if e != nil {
			return e
		}
		public = ips
	}
	listens := func(ports []model.Port, port int) bool {
		for _, p := range ports {
			if p.Protocol == "tcp" && p.Number == port {
				return true
			}
		}
		return false
	}
	localPorts, publicPorts := model.Listeners(s, true), model.PublicListeners(s)
	for _, target := range targets {
		localListener := listens(localPorts, target.Port)
		publicListener := listens(publicPorts, target.Port)
		if !localListener && !publicListener {
			continue
		}
		ips, e := m.resolve(ctx, target.Server)
		if e != nil {
			return e
		}
		for _, ip := range ips {
			own := localListener && (ip.IsLoopback() || ip.IsUnspecified())
			for _, v := range local {
				if localListener && ip.Equal(v) {
					own = true
				}
			}
			// A shared NAT public IP does not expose every container-local port.
			for _, v := range public {
				if publicListener && ip.Equal(v) {
					own = true
				}
			}
			if own {
				return fmt.Errorf("external target %s:%d loops into this server's TCP listener; use a self target or a different endpoint", target.Server, target.Port)
			}
		}
	}
	return nil
}
func hasHop(s *model.State) bool {
	if s == nil {
		return false
	}
	h := s.Nodes["hy2"]
	return h != nil && h.Enabled && h.Hop != ""
}

// HopRules creates only our isolated table and never flushes global rules.
func HopRules(s *model.State) (string, error) {
	if s == nil {
		return "", errors.New("nil state")
	}
	if !hasHop(s) {
		return "", nil
	}
	h := s.Nodes["hy2"]
	ranges, e := model.HopRanges(h.Hop)
	if e != nil {
		return "", e
	}
	if h.Port < 1 || h.Port > 65535 {
		return "", errors.New("invalid HY2 base port")
	}
	var b strings.Builder
	b.WriteString("table inet vpskit {\n chain prerouting {\n  type nat hook prerouting priority dstnat; policy accept;\n")
	for _, r := range ranges {
		fmt.Fprintf(&b, "  meta l4proto udp udp dport %s counter redirect to :%d\n", r.NFT(), h.Port)
	}
	b.WriteString(" }\n}\n")
	return b.String(), nil
}

var hopRulePattern = regexp.MustCompile(`udp dport ([0-9]+(?:-[0-9]+)?) (?:counter(?: packets [0-9]+ bytes [0-9]+)? )?redirect to :([0-9]+)\b`)

func matchesHopRules(text string, h *model.Node) bool {
	ranges, err := model.HopRanges(h.Hop)
	if err != nil || len(ranges) == 0 || !strings.Contains(text, "hook prerouting") {
		return false
	}
	rules := hopRulePattern.FindAllStringSubmatch(text, -1)
	if len(rules) != len(ranges) || strings.Count(text, "redirect to") != len(rules) {
		return false
	}
	for i, r := range ranges {
		if rules[i][1] != r.NFT() || rules[i][2] != strconv.Itoa(h.Port) {
			return false
		}
	}
	return true
}
func (m *Manager) tableExists(ctx context.Context) (bool, error) {
	out, e := m.run(ctx, "nft", "list", "tables")
	if e != nil {
		return false, fmt.Errorf("cannot inspect nft tables; install nftables and verify root/CAP_NET_ADMIN: %w", e)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "table inet vpskit" {
			return true, nil
		}
	}
	return false, nil
}
func (m *Manager) Hop(ctx context.Context, s *model.State) error {
	if e := m.guard(); e != nil {
		return e
	}
	rules, e := HopRules(s)
	if e != nil {
		return e
	}
	if rules == "" {
		return m.ClearHop(ctx)
	}
	exists, e := m.tableExists(ctx)
	if e != nil {
		return e
	}
	if exists {
		rules = "delete table inet vpskit\n" + rules
	}
	// Runner intentionally has no stdin argument; a private batch file lets nft
	// validate then commit the entire replacement as one atomic transaction.
	if e = os.MkdirAll(m.Paths.Etc, 0700); e != nil {
		return e
	}
	file, e := os.CreateTemp(m.Paths.Etc, ".hop-*.nft")
	if e != nil {
		return e
	}
	name := file.Name()
	defer os.Remove(name)
	if _, e = file.WriteString(rules); e != nil {
		file.Close()
		return e
	}
	if e = file.Close(); e != nil {
		return e
	}
	if _, e = m.run(ctx, "nft", "--check", "-f", name); e != nil {
		return e
	}
	_, e = m.run(ctx, "nft", "-f", name)
	return e
}
func (m *Manager) ClearHop(ctx context.Context) error {
	if e := m.guard(); e != nil {
		return e
	}
	// nft is optional when hopping was never enabled. Never hide a permission
	// error when nft is installed: absence and inspection failure are different.
	if m.Run == nil {
		if _, e := exec.LookPath("nft"); e != nil {
			return nil
		}
	}
	exists, e := m.tableExists(ctx)
	if e != nil {
		return e
	}
	if !exists {
		return nil
	}
	_, e = m.run(ctx, "nft", "delete", "table", "inet", "vpskit")
	return e
}

func bindingMatches(l listener, purpose string) bool {
	ip := net.ParseIP(l.address)
	if purpose == "fallback" || purpose == "ws-inner" {
		return ip != nil && ip.IsLoopback()
	}
	return l.address == "*" || (ip != nil && !ip.IsLoopback())
}
