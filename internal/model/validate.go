package model

import (
	"crypto/ecdh"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/mail"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	corePattern  = regexp.MustCompile(`^1[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$`)
	uuidPattern  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	shortPattern = regexp.MustCompile(`^[0-9a-fA-F]{16}$`)
	pathPattern  = regexp.MustCompile(`^/[A-Za-z0-9/_-]{1,100}$`)
	hopPattern   = regexp.MustCompile(`^([0-9]{1,5})-([0-9]{1,5})$`)
)

func hasControls(v string) bool {
	if !utf8.ValidString(v) {
		return true
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}
func fingerprint(v string) bool {
	switch v {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "randomized":
		return true
	}
	return false
}
func validPort(p int) bool { return p >= 1 && p <= 65535 }

// canonicalHost accepts bare IP addresses or ASCII DNS names. It deliberately
// excludes URLs, ports, wildcard names, scoped IPv6, whitespace and header data.
func canonicalHost(v string, domainOnly bool) (string, error) {
	bad := func() (string, error) {
		return "", fmt.Errorf("must be an ASCII domain%s", map[bool]string{false: " or bare IP address", true: ""}[domainOnly])
	}
	if v == "" || len(v) > 254 || hasControls(v) || strings.TrimSpace(v) != v {
		return bad()
	}
	if ip, err := netip.ParseAddr(v); err == nil {
		ip = ip.Unmap()
		if domainOnly || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return bad()
		}
		return ip.Unmap().String(), nil
	}
	for i := 0; i < len(v); i++ {
		if v[i] >= 128 {
			return bad()
		}
	}
	v = strings.TrimSuffix(strings.ToLower(v), ".")
	if len(v) > 253 {
		return bad()
	}
	labels := strings.Split(v, ".")
	if len(labels) < 2 {
		return bad()
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return bad()
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return bad()
			}
		}
	}
	// A numeric final label is commonly an invalid IPv4 literal, not a DNS name.
	last := labels[len(labels)-1]
	if last[0] < 'a' || last[0] > 'z' {
		return bad()
	}
	return v, nil
}

func HopRange(value string) (start, end int, err error) {
	if value == "" {
		return 0, 0, nil
	}
	m := hopPattern.FindStringSubmatch(value)
	if m == nil {
		return 0, 0, fmt.Errorf("hop range must be START-END")
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	if a < 1024 || b > 65535 || a > b || b-a > 4095 {
		return 0, 0, fmt.Errorf("hop range must use ports 1024..65535 and contain at most 4096 ports")
	}
	return a, b, nil
}

func decodeKey(v string) ([]byte, error) {
	// X25519 keys use URL-safe base64, with optional canonical padding.
	if len(v) != 43 && len(v) != 44 {
		return nil, fmt.Errorf("REALITY key must encode exactly 32 bytes")
	}
	encoding := base64.RawURLEncoding.Strict()
	if len(v) == 44 {
		encoding = base64.URLEncoding.Strict()
	}
	b, err := encoding.DecodeString(v)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("REALITY key must be URL-safe base64 encoding 32 bytes")
	}
	return b, nil
}

func validateKeys(n *Node) error {
	privateBytes, err := decodeKey(n.PrivateKey)
	if err != nil {
		return fmt.Errorf("private_key: %w", err)
	}
	publicBytes, err := decodeKey(n.PublicKey)
	if err != nil {
		return fmt.Errorf("public_key: %w", err)
	}
	zero := make([]byte, 32)
	if subtle.ConstantTimeCompare(privateBytes, zero) == 1 {
		return fmt.Errorf("private_key cannot be zero")
	}
	private, err := ecdh.X25519().NewPrivateKey(privateBytes)
	if err != nil {
		return fmt.Errorf("invalid X25519 private_key")
	}
	if subtle.ConstantTimeCompare(private.PublicKey().Bytes(), publicBytes) != 1 {
		return fmt.Errorf("X25519 public_key does not match private_key")
	}
	if !shortPattern.MatchString(n.ShortID) {
		return fmt.Errorf("short_id must contain 16 hexadecimal characters")
	}
	n.PrivateKey = base64.RawURLEncoding.EncodeToString(privateBytes)
	n.PublicKey = base64.RawURLEncoding.EncodeToString(publicBytes)
	n.ShortID = strings.ToLower(n.ShortID)
	return nil
}

func validateVersion(v string) error {
	m := corePattern.FindStringSubmatch(v)
	if m == nil {
		return fmt.Errorf("core_version must be a stable 1.x.y version")
	}
	minor, e1 := strconv.ParseUint(m[1], 10, 32)
	patch, e2 := strconv.ParseUint(m[2], 10, 32)
	if e1 != nil || e2 != nil || minor < 14 || minor == 14 && patch < 7 {
		return fmt.Errorf("core_version must be at least %s", MinimumCoreVersion)
	}
	return nil
}

func validateTarget(t *Target, s *State) error {
	switch t.Mode {
	case "self":
		// Self has exactly one managed listener. Refuse ignored values rather
		// than silently presenting a different target to the operator.
		if t.Server != "" && t.Server != "127.0.0.1" {
			return fmt.Errorf("self target server must be 127.0.0.1")
		}
		if t.Port != 0 && t.Port != s.FallbackPort {
			return fmt.Errorf("self target port must equal fallback_port")
		}
		if t.SNI != "" {
			name, err := canonicalHost(t.SNI, true)
			if err != nil || name != s.Domain {
				return fmt.Errorf("self target sni must equal domain")
			}
		}
		// Keep self targets relative to state settings so later domain or port edits work.
		t.Server, t.Port, t.SNI = "", 0, ""
	case "external":
		var err error
		t.Server, err = canonicalHost(t.Server, false)
		if err != nil {
			return fmt.Errorf("target server: %w", err)
		}
		t.SNI, err = canonicalHost(t.SNI, true)
		if err != nil {
			return fmt.Errorf("target sni: %w", err)
		}
		if !validPort(t.Port) {
			return fmt.Errorf("target port must be 1..65535")
		}
		if ip, e := netip.ParseAddr(t.Server); e == nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
			return fmt.Errorf("external target cannot use a loopback or link-local address")
		}
		// Catch literal/name-equal loops offline. DNS aliases and local network
		// addresses also require the platform preflight/probe loop guard.
		for _, p := range PublicPorts(s) {
			if p.Protocol != "tcp" || p.Number != t.Port {
				continue
			}
			if t.Server == s.Server || t.Server == s.Domain {
				return fmt.Errorf("external target loops into a local TCP listener")
			}
			if w := s.Nodes["ws"]; w != nil && w.Enabled && !w.CDN && t.Server == w.Host {
				return fmt.Errorf("external target loops into a local TCP listener")
			}
		}
	default:
		return fmt.Errorf("target mode must be self or external")
	}
	return nil
}

// Validate normalizes schema1 to schema2 only after every check succeeds.
// Invalid input leaves the caller's state untouched and errors omit credentials.
func Validate(s *State) error {
	if s == nil {
		return fmt.Errorf("state is required")
	}
	copy := Clone(s)
	if err := validate(copy); err != nil {
		return err
	}
	*s = *copy
	return nil
}

func validate(s *State) error {
	if s.Schema != 1 && s.Schema != 2 {
		return fmt.Errorf("unsupported schema: %d", s.Schema)
	}
	if err := validateVersion(s.CoreVersion); err != nil {
		return err
	}
	var err error
	s.Server, err = canonicalHost(s.Server, false)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	if s.RealityMode != "self" && s.RealityMode != "external" {
		return fmt.Errorf("reality_mode must be self or external")
	}
	if !fingerprint(s.Fingerprint) {
		return fmt.Errorf("unsupported fingerprint")
	}
	if !validPort(s.FallbackPort) || !validPort(s.WSInnerPort) {
		return fmt.Errorf("fallback_port and ws_inner_port must be 1..65535")
	}
	if len(s.Nodes) != len(kindOrder) {
		return fmt.Errorf("nodes must contain exactly reality, anytls, ws, hy2")
	}
	for _, k := range kindOrder {
		if s.Nodes[k] == nil {
			return fmt.Errorf("nodes.%s is required", k)
		}
	}
	if s.Domain != "" || hasSelf(s) || s.Nodes["hy2"].Enabled {
		s.Domain, err = canonicalHost(s.Domain, true)
		if err != nil {
			return fmt.Errorf("domain: %w", err)
		}
	}
	if s.Email != "" {
		addr, e := mail.ParseAddress(s.Email)
		if e != nil || hasControls(s.Email) || addr.Address != s.Email || len(s.Email) > 254 {
			return fmt.Errorf("email must be a plain email address")
		}
		at := strings.LastIndexByte(s.Email, '@')
		if at < 1 {
			return fmt.Errorf("invalid email")
		}
		if _, e := canonicalHost(s.Email[at+1:], true); e != nil {
			return fmt.Errorf("email domain: %w", e)
		}
	}
	if NeedsCert(s) || s.CertificateMode != "" {
		if s.CertificateMode != "cloudflare" && s.CertificateMode != "files" {
			return fmt.Errorf("certificate_mode must be cloudflare or files")
		}
	}
	if s.HY2CA != "" {
		if s.CertificateMode != "files" {
			return fmt.Errorf("hy2_ca requires certificate_mode files; clear hy2_ca when switching to a public CA")
		}
		if _, err := ParseHY2CA(s.HY2CA); err != nil {
			return err
		}
	}
	// These names are owned by generated groups/inbounds or Mihomo's builtins.
	// A native sing-box check alone cannot detect a Mihomo export collision.
	names := map[string]bool{"proxy": true, "direct": true, "local": true,
		"reject": true, "reject-drop": true, "pass": true, "compatible": true}
	enabled := 0
	for _, k := range kindOrder {
		n := s.Nodes[k]
		if !n.Enabled {
			continue
		}
		enabled++
		if strings.TrimSpace(n.Name) != n.Name || n.Name == "" || utf8.RuneCountInString(n.Name) > 80 || hasControls(n.Name) {
			return fmt.Errorf("nodes.%s.name must be 1..80 characters without surrounding whitespace or controls", k)
		}
		folded := strings.ToLower(n.Name)
		if names[folded] {
			return fmt.Errorf("nodes.%s.name is duplicate or reserved", k)
		}
		names[folded] = true
		if !validPort(n.Port) {
			return fmt.Errorf("nodes.%s.port must be 1..65535", k)
		}
		if n.ExternalPort != 0 && !validPort(n.ExternalPort) {
			return fmt.Errorf("nodes.%s.external_port must be 0 or 1..65535", k)
		}
		if n.Fingerprint != "" && !fingerprint(n.Fingerprint) {
			return fmt.Errorf("nodes.%s: unsupported fingerprint", k)
		}
		if k == "reality" || k == "ws" {
			if !uuidPattern.MatchString(n.UUID) {
				return fmt.Errorf("nodes.%s.uuid must be a canonical UUID", k)
			}
			raw, _ := hex.DecodeString(strings.ReplaceAll(n.UUID, "-", ""))
			if subtle.ConstantTimeCompare(raw, make([]byte, 16)) == 1 {
				return fmt.Errorf("nodes.%s.uuid cannot be nil", k)
			}
			n.UUID = strings.ToLower(n.UUID)
		} else if len(n.Password) < 16 || len(n.Password) > 1024 || hasControls(n.Password) {
			return fmt.Errorf("nodes.%s.password must be 16..1024 bytes without controls", k)
		}
		if k == "reality" || k == "anytls" {
			if err := validateKeys(n); err != nil {
				return fmt.Errorf("nodes.%s: %w", k, err)
			}
		} else if n.Target != nil {
			return fmt.Errorf("nodes.%s cannot have a REALITY target", k)
		}
	}
	if enabled == 0 {
		return fmt.Errorf("at least one node must be enabled")
	}
	w := s.Nodes["ws"]
	if w.Enabled {
		w.Host, err = canonicalHost(w.Host, true)
		if err != nil {
			return fmt.Errorf("nodes.ws.host: %w", err)
		}
		if !pathPattern.MatchString(w.Path) || strings.Contains(w.Path, "//") {
			return fmt.Errorf("nodes.ws.path must be / followed by 1..100 ASCII letters, digits, underscores, hyphens or non-repeated slashes")
		}
		if w.CDN {
			if ClientPort(w) != w.Port {
				return fmt.Errorf("nodes.ws: CDN requires matching listen and external ports; custom CDN origin port rules are not managed")
			}
			switch w.Port {
			case 443, 2053, 2083, 2087, 2096, 8443:
			default:
				return fmt.Errorf("nodes.ws.port is not a supported CDN HTTPS port")
			}
			if hasSelf(s) && w.Host == s.Domain {
				return fmt.Errorf("CDN WS host must differ from the self REALITY domain")
			}
		}
	}
	h := s.Nodes["hy2"]
	if h.Enabled {
		ranges, err := HopRanges(h.Hop)
		if err != nil {
			return fmt.Errorf("nodes.hy2: %w", err)
		}
		parts := make([]string, len(ranges))
		for i, r := range ranges {
			parts[i] = r.String()
		}
		h.Hop = strings.Join(parts, ",")
		if h.Hop != "" && ClientPort(h) != h.Port {
			return fmt.Errorf("nodes.hy2: external_port remapping cannot be combined with hopping; disable hopping or forward the range unchanged")
		}
		if h.HopSeconds < 5 || h.HopSeconds > 600 {
			return fmt.Errorf("nodes.hy2.hop_seconds must be 5..600")
		}
		if h.Obfs != "none" && h.Obfs != "salamander" {
			return fmt.Errorf("nodes.hy2.obfs must be none or salamander")
		}
		if h.Obfs == "salamander" && (len(h.ObfsPassword) < 16 || len(h.ObfsPassword) > 1024 || hasControls(h.ObfsPassword)) {
			return fmt.Errorf("nodes.hy2.obfs_password must be 16..1024 bytes without controls")
		}
	}
	// Resolve the global external target only when active or explicitly supplied.
	externalUsed := false
	for _, k := range []string{"reality", "anytls"} {
		n := s.Nodes[k]
		if n.Enabled && n.Target == nil && s.RealityMode == "external" {
			externalUsed = true
		}
	}
	if externalUsed || s.External.Server != "" || s.External.SNI != "" {
		t := Target{Mode: "external", Server: s.External.Server, Port: s.External.Port, SNI: s.External.SNI}
		if err := validateTarget(&t, s); err != nil {
			return fmt.Errorf("external: %w", err)
		}
		s.External = External{Server: t.Server, Port: t.Port, SNI: t.SNI}
	} else if s.External.Port != 0 && !validPort(s.External.Port) {
		return fmt.Errorf("external.port must be 1..65535")
	}
	for _, k := range []string{"reality", "anytls"} {
		n := s.Nodes[k]
		if n.Enabled && n.Target != nil {
			if err := validateTarget(n.Target, s); err != nil {
				return fmt.Errorf("nodes.%s: %w", k, err)
			}
		}
	}
	if err := validateSubscription(s); err != nil {
		return err
	}
	// HY2 is the sole UDP listener. Its bounded, disjoint hop ranges were
	// validated above and cannot collide with TCP, even on the same number.
	type binding struct {
		protocol string
		number   int
	}
	used := make(map[binding]string)
	for _, p := range Listeners(s, true) {
		key := binding{p.Protocol, p.Number}
		if other, ok := used[key]; ok {
			return fmt.Errorf("%s port %d conflict: %s and %s", p.Protocol, p.Number, other, p.Purpose)
		}
		used[key] = p.Purpose
	}
	public := make(map[binding]string)
	for _, p := range PublicListeners(s) {
		key := binding{p.Protocol, p.Number}
		if other, ok := public[key]; ok {
			return fmt.Errorf("public %s port %d conflict: %s and %s", p.Protocol, p.Number, other, p.Purpose)
		}
		public[key] = p.Purpose
	}
	s.Schema = 2
	return nil
}

// ParseHY2CA accepts one self-signed CA, never a key or an unbounded PEM bundle.
// Clients still verify the server leaf's signature, name, validity and purpose.
func ParseHY2CA(value string) (*x509.Certificate, error) {
	bad := func() (*x509.Certificate, error) {
		return nil, fmt.Errorf("hy2_ca must contain one current self-signed CA certificate")
	}
	if len(value) > 64*1024 || strings.Count(value, "-----BEGIN ") != 1 || !strings.HasPrefix(strings.TrimSpace(value), "-----BEGIN CERTIFICATE-----") {
		return bad()
	}
	block, rest := pem.Decode([]byte(value))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || strings.TrimSpace(string(rest)) != "" {
		return bad()
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) || ca.CheckSignatureFrom(ca) != nil {
		return bad()
	}
	return ca, nil
}
