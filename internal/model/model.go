// Package model defines VPSKit's on-disk state and validates it before use.
package model

import (
	"path/filepath"
	"sort"
)

const Version = "0.3.2"
const CoreVersion = "1.14.9"
const MinimumCoreVersion = "1.14.7"

var Kinds = []string{"reality", "anytls", "ws", "hy2"}

// kindOrder is kept private so callers cannot change validation by mutating Kinds.
var kindOrder = [...]string{"reality", "anytls", "ws", "hy2"}

type External struct {
	Server string `json:"server"`
	Port   int    `json:"port"`
	SNI    string `json:"sni"`
}
type Target struct {
	Mode   string `json:"mode"`
	Server string `json:"server"`
	Port   int    `json:"port"`
	SNI    string `json:"sni"`
}
type Node struct {
	Enabled      bool    `json:"enabled"`
	Name         string  `json:"name"`
	Port         int     `json:"port"`
	ExternalPort int     `json:"external_port,omitempty"`
	UUID         string  `json:"uuid,omitempty"`
	Password     string  `json:"password,omitempty"`
	PrivateKey   string  `json:"private_key,omitempty"`
	PublicKey    string  `json:"public_key,omitempty"`
	ShortID      string  `json:"short_id,omitempty"`
	Host         string  `json:"host,omitempty"`
	Path         string  `json:"path,omitempty"`
	CDN          bool    `json:"cdn,omitempty"`
	Hop          string  `json:"hop,omitempty"`
	HopSeconds   int     `json:"hop_seconds,omitempty"`
	Obfs         string  `json:"obfs,omitempty"`
	ObfsPassword string  `json:"obfs_password,omitempty"`
	Fingerprint  string  `json:"fingerprint,omitempty"`
	Target       *Target `json:"target,omitempty"`
}
type State struct {
	Subscription    *Subscription    `json:"subscription,omitempty"`
	Schema          int              `json:"schema"`
	CoreVersion     string           `json:"core_version"`
	Server          string           `json:"server"`
	Domain          string           `json:"domain"`
	RealityMode     string           `json:"reality_mode"`
	External        External         `json:"external"`
	Fingerprint     string           `json:"fingerprint"`
	IPv6            bool             `json:"ipv6"`
	FallbackPort    int              `json:"fallback_port"`
	WSInnerPort     int              `json:"ws_inner_port"`
	HY2CA           string           `json:"hy2_ca,omitempty"`
	CertificateMode string           `json:"certificate_mode"`
	Email           string           `json:"email"`
	Nodes           map[string]*Node `json:"nodes"`
}

type Paths struct{ Etc, Data, Lib, Self string }

func PathsAt(root string) Paths {
	if root == "" {
		return Paths{Etc: "/etc/vpskit", Data: "/var/lib/vpskit", Lib: "/usr/local/lib/vpskit", Self: "/usr/local/bin/vpskit"}
	}
	return Paths{
		Etc:  filepath.Join(root, "etc", "vpskit"),
		Data: filepath.Join(root, "var", "lib", "vpskit"),
		Lib:  filepath.Join(root, "usr", "local", "lib", "vpskit"),
		Self: filepath.Join(root, "usr", "local", "bin", "vpskit"),
	}
}
func (p Paths) State() string   { return filepath.Join(p.Etc, "state.json") }
func (p Paths) Applied() string { return filepath.Join(p.Etc, "applied-state.json") }
func (p Paths) Config() string  { return filepath.Join(p.Etc, "server.json") }
func (p Paths) Cert() string    { return filepath.Join(p.Etc, "tls", "fullchain.pem") }
func (p Paths) Key() string     { return filepath.Join(p.Etc, "tls", "privkey.pem") }
func (p Paths) Core() string    { return filepath.Join(p.Lib, "sing-box") }
func (p Paths) Exports() string { return filepath.Join(p.Data, "exports") }

func Clone(s *State) *State {
	if s == nil {
		return nil
	}
	out := *s
	if s.Subscription != nil {
		sub := *s.Subscription
		out.Subscription = &sub
	}
	if s.Nodes != nil {
		out.Nodes = make(map[string]*Node, len(s.Nodes))
		for k, n := range s.Nodes {
			if n == nil {
				out.Nodes[k] = nil
				continue
			}
			v := *n
			if n.Target != nil {
				t := *n.Target
				v.Target = &t
			}
			out.Nodes[k] = &v
		}
	}
	return &out
}

// EffectiveTarget resolves only the two REALITY-bearing protocols. Self always
// uses the managed loopback listener and the state's certificate domain.
func EffectiveTarget(s *State, kind string) Target {
	if s == nil {
		return Target{}
	}
	t := Target{Mode: s.RealityMode, Server: s.External.Server, Port: s.External.Port, SNI: s.External.SNI}
	if n := s.Nodes[kind]; n != nil && n.Target != nil {
		t = *n.Target
	}
	if t.Mode == "self" {
		return Target{Mode: "self", Server: "127.0.0.1", Port: s.FallbackPort, SNI: s.Domain}
	}
	return t
}

func EffectiveFingerprint(s *State, n *Node) string {
	if n != nil && n.Fingerprint != "" {
		return n.Fingerprint
	}
	if s == nil {
		return ""
	}
	return s.Fingerprint
}

// ClientPort returns the public ingress port supplied by the operator. Zero
// preserves direct-listener behavior; setting it never creates a NAT mapping.
func ClientPort(n *Node) int {
	if n.ExternalPort != 0 {
		return n.ExternalPort
	}
	return n.Port
}

func hasSelf(s *State) bool {
	if s == nil {
		return false
	}
	for _, k := range []string{"reality", "anytls"} {
		if n := s.Nodes[k]; n != nil && n.Enabled && EffectiveTarget(s, k).Mode == "self" {
			return true
		}
	}
	return false
}

func CertDomains(s *State) []string {
	if s == nil {
		return nil
	}
	names := make(map[string]bool)
	if s.Subscription != nil {
		domain, _ := SubscriptionEndpoint(s)
		names[domain] = true
	}
	if hasSelf(s) {
		names[s.Domain] = true
	}
	if n := s.Nodes["hy2"]; n != nil && n.Enabled {
		names[s.Domain] = true
	}
	if n := s.Nodes["ws"]; n != nil && n.Enabled {
		names[n.Host] = true
	}
	out := make([]string, 0, len(names))
	for name := range names {
		if name != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
func NeedsCert(s *State) bool {
	if s != nil && s.Subscription != nil {
		return true
	}
	// Do not let a missing, invalid domain suppress certificate validation.
	if hasSelf(s) {
		return true
	}
	if s == nil {
		return false
	}
	for _, k := range []string{"ws", "hy2"} {
		if n := s.Nodes[k]; n != nil && n.Enabled {
			return true
		}
	}
	return false
}
func NeedsWeb(s *State) bool {
	if s != nil && s.Subscription != nil {
		return true
	}
	if hasSelf(s) {
		return true
	}
	if s == nil {
		return false
	}
	n := s.Nodes["ws"]
	return n != nil && n.Enabled
}

type Port struct {
	Protocol string
	Number   int
	Purpose  string
}

// Ports returns local bindings, including the UDP redirect range. With internal
// true it also includes managed loopback listeners. Protocols are lowercase.
func Ports(s *State, internal bool) []Port {
	return ports(s, internal, true)
}

// Listeners lists actual sockets. Redirect ranges are not separate sockets.
func Listeners(s *State, internal bool) []Port { return ports(s, internal, false) }
func ports(s *State, internal, expand bool) []Port {
	if s == nil {
		return nil
	}
	var out []Port
	for _, k := range kindOrder {
		n := s.Nodes[k]
		if n == nil || !n.Enabled {
			continue
		}
		protocol := "tcp"
		if k == "hy2" {
			protocol = "udp"
		}
		out = append(out, Port{protocol, n.Port, k})
		if expand && k == "hy2" {
			ranges, _ := HopRanges(n.Hop)
			for _, r := range ranges {
				for p := r.Start; p <= r.End; p++ {
					if p != n.Port {
						out = append(out, Port{"udp", p, "hy2-hop"})
					}
				}
			}
		}
	}
	if s.Subscription != nil && s.Subscription.Port > 0 {
		out = append(out, Port{"tcp", s.Subscription.Port, "subscription"})
	}
	if internal {
		if hasSelf(s) {
			out = append(out, Port{"tcp", s.FallbackPort, "fallback"})
		}
		if n := s.Nodes["ws"]; n != nil && n.Enabled {
			out = append(out, Port{"tcp", s.WSInnerPort, "ws-inner"})
		}
	}
	return out
}

// PublicPorts describes ingress on State.Server, including the WS origin when
// CDN is enabled. Local socket/firewall inspection must use Ports instead.
func PublicPorts(s *State) []Port {
	return publicPorts(s, true)
}

func PublicListeners(s *State) []Port { return publicPorts(s, false) }
func publicPorts(s *State, expand bool) []Port {
	out := ports(s, false, expand)
	for i, p := range out {
		if p.Purpose == "subscription" && s.Subscription.ExternalPort != 0 {
			out[i].Number = s.Subscription.ExternalPort
		}
		if n := s.Nodes[p.Purpose]; n != nil {
			out[i].Number = ClientPort(n)
		}
	}
	return out
}
