package model

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func validState(t *testing.T) *State {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server, s.Domain, s.Nodes["ws"].Host = "203.0.113.10", "origin.example.com", "ws.example.com"
	return s
}

func TestNewCredentialsAndDefaults(t *testing.T) {
	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if a.Schema != 2 || a.CoreVersion != CoreVersion || a.IPv6 || a.Server != "" || a.Domain != "" {
		t.Fatal("unexpected template defaults")
	}
	if a.FallbackPort != 24443 || a.WSInnerPort != 10080 || a.External.Port != 443 {
		t.Fatal("unexpected internal defaults")
	}
	ports := []int{443, 9443, 8443, 443}
	secrets := map[string]bool{}
	for i, k := range kindOrder {
		n, other := a.Nodes[k], b.Nodes[k]
		if !n.Enabled || n.Port != ports[i] {
			t.Fatalf("%s defaults", k)
		}
		values := []string{}
		if k == "reality" || k == "ws" {
			if !uuidPattern.MatchString(n.UUID) || n.UUID[14] != '4' || !strings.ContainsRune("89ab", rune(n.UUID[19])) || n.UUID == other.UUID {
				t.Fatalf("%s UUID", k)
			}
			values = append(values, n.UUID)
		} else {
			if len(n.Password) < 32 || n.Password == other.Password {
				t.Fatalf("%s password", k)
			}
			values = append(values, n.Password)
		}
		if k == "reality" || k == "anytls" {
			if err := validateKeys(n); err != nil {
				t.Fatal(err)
			}
			if n.PrivateKey == other.PrivateKey || n.ShortID == other.ShortID {
				t.Fatal("reused REALITY credentials")
			}
			values = append(values, n.PrivateKey, n.ShortID)
		}
		for _, secret := range values {
			if secrets[secret] {
				t.Fatal("credential reused across nodes")
			}
			secrets[secret] = true
		}
	}
	if a.Nodes["ws"].Host != "" || a.Nodes["ws"].CDN || a.Nodes["ws"].Path == b.Nodes["ws"].Path {
		t.Fatal("WS defaults")
	}
	h := a.Nodes["hy2"]
	if h.Hop != "" || h.HopSeconds != 30 || h.Obfs != "none" || len(h.ObfsPassword) < 32 {
		t.Fatal("HY2 defaults")
	}
	if err := Validate(a); err == nil {
		t.Fatal("blank template should require deployment addresses")
	}
}

func TestValidateRejectsUnsafeState(t *testing.T) {
	base := validState(t)
	tests := []struct {
		name   string
		mutate func(*State)
	}{
		{"unsupported schema", func(s *State) { s.Schema = 3 }},
		{"missing schema", func(s *State) { s.Schema = 0 }},
		{"invalid version separators", func(s *State) { s.CoreVersion = "1x14y7" }},
		{"version below minimum", func(s *State) { s.CoreVersion = "1.14.6" }},
		{"prerelease version", func(s *State) { s.CoreVersion = "1.14.7-rc.1" }},
		{"version injection", func(s *State) { s.CoreVersion = "1.14.7;id" }},
		{"overflow version", func(s *State) { s.CoreVersion = "1.99999999999999999999999.0" }},
		{"mapped unspecified server", func(s *State) { s.Server = "::ffff:0.0.0.0" }},
		{"server url", func(s *State) { s.Server = "https://example.com" }},
		{"server shell", func(s *State) { s.Server = "example.com;id" }},
		{"server newline", func(s *State) { s.Server = "example.com\nHost:evil" }},
		{"server whitespace", func(s *State) { s.Server = " example.com" }},
		{"server with port", func(s *State) { s.Server = "example.com:443" }},
		{"server ipv6 zone", func(s *State) { s.Server = "fe80::1%eth0" }},
		{"unspecified server", func(s *State) { s.Server = "0.0.0.0" }},
		{"bad numeric ip", func(s *State) { s.Server = "999.999.999.999" }},
		{"ip domain", func(s *State) { s.Domain = "203.0.113.10" }},
		{"wildcard domain", func(s *State) { s.Domain = "*.example.com" }},
		{"domain label hyphen", func(s *State) { s.Domain = "bad-.example.com" }},
		{"unicode case mapping domain", func(s *State) { s.Domain = "K.example.com" }},
		{"domain unicode", func(s *State) { s.Domain = "例子.com" }},
		{"oversized label", func(s *State) { s.Domain = strings.Repeat("a", 64) + ".com" }},
		{"invalid mode", func(s *State) { s.RealityMode = "proxy" }},
		{"unknown fingerprint", func(s *State) { s.Fingerprint = "bad" }},
		{"node fingerprint", func(s *State) { s.Nodes["anytls"].Fingerprint = "bad" }},
		{"nil node", func(s *State) { s.Nodes["reality"] = nil }},
		{"missing node", func(s *State) { delete(s.Nodes, "ws") }},
		{"unknown node", func(s *State) { s.Nodes["extra"] = &Node{} }},
		{"all disabled", func(s *State) {
			for _, n := range s.Nodes {
				n.Enabled = false
			}
		}},
		{"empty name", func(s *State) { s.Nodes["reality"].Name = "" }},
		{"long name", func(s *State) { s.Nodes["reality"].Name = strings.Repeat("字", 81) }},
		{"control name", func(s *State) { s.Nodes["reality"].Name = "bad\nname" }},
		{"bidi name", func(s *State) { s.Nodes["reality"].Name = "bad\u202ename" }},
		{"reserved proxy name", func(s *State) { s.Nodes["reality"].Name = "PrOxY" }},
		{"reserved local name", func(s *State) { s.Nodes["reality"].Name = "LOCAL" }},
		{"reserved direct name", func(s *State) { s.Nodes["reality"].Name = "DIRECT" }},
		{"duplicate name", func(s *State) { s.Nodes["anytls"].Name = s.Nodes["reality"].Name }},
		{"duplicate name case", func(s *State) { s.Nodes["anytls"].Name = strings.ToLower(s.Nodes["reality"].Name) }},
		{"tcp port clash", func(s *State) { s.Nodes["anytls"].Port = s.Nodes["reality"].Port }},
		{"public fallback clash", func(s *State) { s.FallbackPort = 443 }},
		{"public ws internal clash", func(s *State) { s.WSInnerPort = 9443 }},
		{"internal fallback clash", func(s *State) { s.WSInnerPort = s.FallbackPort }},
		{"zero port", func(s *State) { s.Nodes["hy2"].Port = 0 }},
		{"overflow port", func(s *State) { s.Nodes["ws"].Port = 65536 }},
		{"negative fallback port", func(s *State) { s.FallbackPort = -1 }},
		{"invalid internal port", func(s *State) { s.WSInnerPort = 65536 }},
		{"short password", func(s *State) { s.Nodes["anytls"].Password = "short" }},
		{"password controls", func(s *State) { s.Nodes["hy2"].Password = strings.Repeat("a", 16) + "\n" }},
		{"invalid uuid", func(s *State) { s.Nodes["ws"].UUID = "bad" }},
		{"nil uuid", func(s *State) { s.Nodes["ws"].UUID = "00000000-0000-0000-0000-000000000000" }},
		{"key format", func(s *State) { s.Nodes["reality"].PrivateKey = "not-base64" }},
		{"key pair mismatch", func(s *State) { s.Nodes["reality"].PublicKey = s.Nodes["anytls"].PublicKey }},
		{"zero private key", func(s *State) { s.Nodes["reality"].PrivateKey = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }},
		{"short id length", func(s *State) { s.Nodes["anytls"].ShortID = "ff" }},
		{"short id hex", func(s *State) { s.Nodes["reality"].ShortID = "zzzzzzzzzzzzzzzz" }},
		{"WS host header injection", func(s *State) { s.Nodes["ws"].Host = "ws.example.com\r\nX-Evil: 1" }},
		{"WS ipv6 SNI", func(s *State) { s.Nodes["ws"].Host = "2001:db8::1" }},
		{"WS path traversal", func(s *State) { s.Nodes["ws"].Path = "/a/../b" }},
		{"WS encoded path traversal", func(s *State) { s.Nodes["ws"].Path = "/%2e%2e/b" }},
		{"WS path query", func(s *State) { s.Nodes["ws"].Path = "/a?b=c" }},
		{"WS path backslash", func(s *State) { s.Nodes["ws"].Path = "/a\\b" }},
		{"WS repeated slashes", func(s *State) { s.Nodes["ws"].Path = "//evil" }},
		{"WS root path", func(s *State) { s.Nodes["ws"].Path = "/" }},
		{"WS long path", func(s *State) { s.Nodes["ws"].Path = "/" + strings.Repeat("a", 101) }},
		{"CDN self conflict", func(s *State) { s.Nodes["ws"].CDN = true; s.Nodes["ws"].Host = strings.ToUpper(s.Domain) + "." }},
		{"CDN port unsupported", func(s *State) { s.Nodes["ws"].CDN = true; s.Nodes["ws"].Port = 8444 }},
		{"hop reversed", func(s *State) { s.Nodes["hy2"].Hop = "20001-20000" }},
		{"hop too large", func(s *State) { s.Nodes["hy2"].Hop = "20000-24096" }},
		{"hop low port", func(s *State) { s.Nodes["hy2"].Hop = "443-444" }},
		{"hop interval low", func(s *State) { s.Nodes["hy2"].HopSeconds = 4 }},
		{"hop interval high", func(s *State) { s.Nodes["hy2"].HopSeconds = 601 }},
		{"obfs unknown", func(s *State) { s.Nodes["hy2"].Obfs = "xor" }},
		{"obfs weak password", func(s *State) { s.Nodes["hy2"].Obfs = "salamander"; s.Nodes["hy2"].ObfsPassword = "short" }},
		{"obfs control password", func(s *State) {
			s.Nodes["hy2"].Obfs = "salamander"
			s.Nodes["hy2"].ObfsPassword = strings.Repeat("a", 16) + "\x00"
		}},
		{"cert mode", func(s *State) { s.CertificateMode = "insecure" }},
		{"email header", func(s *State) { s.Email = "a@example.com\r\nBcc: b@example.com" }},
		{"email display name", func(s *State) { s.Email = "Owner <a@example.com>" }},
		{"external bad SNI", func(s *State) {
			s.RealityMode = "external"
			s.External = External{"target.example.com", 443, "203.0.113.5"}
		}},
		{"external localhost", func(s *State) {
			s.RealityMode = "external"
			s.External = External{"127.0.0.1", 443, "target.example.com"}
		}},
		{"external mapped localhost", func(s *State) {
			s.RealityMode = "external"
			s.External = External{"::ffff:127.0.0.1", 443, "target.example.com"}
		}},
		{"external local address loop", func(s *State) { s.RealityMode = "external"; s.External = External{s.Server, 443, "target.example.com"} }},
		{"external self hostname loop", func(s *State) { s.RealityMode = "external"; s.External = External{s.Domain, 9443, s.Domain} }},
		{"external WS hostname loop", func(s *State) {
			s.RealityMode = "external"
			s.External = External{s.Nodes["ws"].Host, 8443, s.Nodes["ws"].Host}
		}},
		{"node target mode", func(s *State) { s.Nodes["anytls"].Target = &Target{Mode: "bad"} }},
		{"node target port", func(s *State) {
			s.Nodes["reality"].Target = &Target{Mode: "external", Server: "target.example.com", SNI: "target.example.com", Port: 0}
		}},
		{"node target SNI", func(s *State) {
			s.Nodes["anytls"].Target = &Target{Mode: "external", Server: "target.example.com", SNI: "a.example.com/evil", Port: 443}
		}},
		{"self target different address", func(s *State) { s.Nodes["reality"].Target = &Target{Mode: "self", Server: "evil.example.com"} }},
		{"self target different port", func(s *State) { s.Nodes["reality"].Target = &Target{Mode: "self", Port: 443} }},
		{"self target different SNI", func(s *State) { s.Nodes["reality"].Target = &Target{Mode: "self", SNI: "other.example.com"} }},
		{"non REALITY target", func(s *State) {
			s.Nodes["ws"].Target = &Target{Mode: "external", Server: "example.com", Port: 443, SNI: "example.com"}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := Clone(base)
			tc.mutate(s)
			before := Clone(s)
			err := Validate(s)
			if err == nil {
				t.Fatal("accepted invalid input")
			}
			if !reflect.DeepEqual(s, before) {
				t.Fatal("failed validation mutated input")
			}
			for _, n := range s.Nodes {
				if n == nil {
					continue
				}
				for _, secret := range []string{n.PrivateKey, n.Password, n.ObfsPassword} {
					if len(secret) >= 16 && strings.Contains(err.Error(), secret) {
						t.Fatal("error exposed a credential")
					}
				}
			}
		})
	}
	if Validate(nil) == nil {
		t.Fatal("accepted nil")
	}
}

func TestNormalizeAndNodeOverrides(t *testing.T) {
	s := validState(t)
	s.Schema = 1
	s.Server = "2001:0db8:0:0::1"
	s.Domain = "ORIGIN.EXAMPLE.COM."
	s.Nodes["ws"].Host = "WS.EXAMPLE.COM."
	s.Nodes["reality"].ShortID = strings.ToUpper(s.Nodes["reality"].ShortID)
	n := s.Nodes["anytls"]
	n.Target = &Target{Mode: "external", Server: "TARGET.EXAMPLE.NET.", Port: 443, SNI: "SNI.EXAMPLE.NET."}
	n.Fingerprint = "firefox"
	for _, k := range []string{"reality", "anytls"} {
		n := s.Nodes[k]
		for _, v := range []*string{&n.PrivateKey, &n.PublicKey} {
			b, err := decodeKey(*v)
			if err != nil {
				t.Fatal(err)
			}
			*v = base64.URLEncoding.EncodeToString(b)
		}
	}
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if s.Schema != 2 || s.Server != "2001:db8::1" || s.Domain != "origin.example.com" || s.Nodes["ws"].Host != "ws.example.com" {
		t.Fatal("normalization failed")
	}
	want := Target{Mode: "external", Server: "target.example.net", Port: 443, SNI: "sni.example.net"}
	if got := EffectiveTarget(s, "anytls"); got != want {
		t.Fatalf("override: %+v", got)
	}
	if got := EffectiveTarget(s, "reality"); got != (Target{"self", "127.0.0.1", 24443, "origin.example.com"}) {
		t.Fatalf("self: %+v", got)
	}
	if EffectiveFingerprint(s, s.Nodes["anytls"]) != "firefox" || EffectiveFingerprint(s, s.Nodes["ws"]) != "chrome" {
		t.Fatal("fingerprint resolution")
	}
	if len(s.Nodes["reality"].PrivateKey) != 43 {
		t.Fatal("key padding not normalized")
	}
	before := Clone(s)
	if err := Validate(s); err != nil || !reflect.DeepEqual(before, s) {
		t.Fatal("validation not idempotent")
	}
}

func TestCertAndWebUseEnabledEffectiveTargets(t *testing.T) {
	s := validState(t)
	for _, n := range s.Nodes {
		n.Enabled = false
	}
	if NeedsCert(s) || NeedsWeb(s) || len(CertDomains(s)) != 0 {
		t.Fatal("disabled nodes require resources")
	}
	s.Nodes["reality"].Enabled = true
	s.Nodes["reality"].Target = &Target{Mode: "external", Server: "target.example.net", Port: 443, SNI: "target.example.net"}
	s.Domain = ""
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if NeedsCert(s) || NeedsWeb(s) {
		t.Fatal("effective external requires no local web/cert")
	}
	s.RealityMode = "external"
	s.Domain = "origin.example.com"
	s.Nodes["anytls"].Enabled = true
	s.Nodes["anytls"].Target = &Target{Mode: "self"}
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if !NeedsCert(s) || !NeedsWeb(s) || !reflect.DeepEqual(CertDomains(s), []string{"origin.example.com"}) {
		t.Fatal("node self override needs resources")
	}
	s.Nodes["ws"].Enabled = true
	s.Nodes["hy2"].Enabled = true
	want := []string{"origin.example.com", "ws.example.com"}
	if !reflect.DeepEqual(CertDomains(s), want) {
		t.Fatalf("domains: %v", CertDomains(s))
	}
	s.Nodes["ws"].Host = s.Domain
	if len(CertDomains(s)) != 1 {
		t.Fatal("certificate names not deduplicated")
	}
	s.Nodes["reality"].Enabled = false
	s.Nodes["anytls"].Enabled = false
	s.Nodes["ws"].Enabled = false
	if !NeedsCert(s) || NeedsWeb(s) {
		t.Fatal("HY2 requires cert only")
	}
}

func TestCDNConflictUsesPerNodeMode(t *testing.T) {
	s := validState(t)
	s.Nodes["ws"].CDN = true
	s.Nodes["ws"].Host = s.Domain
	for _, k := range []string{"reality", "anytls"} {
		s.Nodes[k].Target = &Target{Mode: "external", Server: "target.example.net", Port: 443, SNI: "target.example.net"}
	}
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	s.RealityMode = "external"
	s.Nodes["anytls"].Target = &Target{Mode: "self"}
	if err := Validate(s); err == nil {
		t.Fatal("missed node self/CDN conflict")
	}
}

func TestHopRangeBoundaries(t *testing.T) {
	tests := []struct {
		value string
		a, b  int
		valid bool
	}{
		{"", 0, 0, true}, {"1024-1024", 1024, 1024, true}, {"61440-65535", 61440, 65535, true},
		{"1024-5119", 1024, 5119, true}, {"1024-5120", 0, 0, false}, {"1023-1024", 0, 0, false},
		{"65535-65536", 0, 0, false}, {"20000-19999", 0, 0, false}, {"1-2;id", 0, 0, false},
		{"20000:20100", 0, 0, false}, {" 20000-20100", 0, 0, false}, {"20000-20100\n", 0, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.value, func(t *testing.T) {
			a, b, err := HopRange(tc.value)
			if (err == nil) != tc.valid || a != tc.a || b != tc.b {
				t.Fatalf("got %d %d %v", a, b, err)
			}
		})
	}
}

func TestPortsIncludeLoopbackAndHopWithoutTCPUDPClash(t *testing.T) {
	s := validState(t)
	s.Nodes["hy2"].Hop = "20000-20002"
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if got := len(Ports(s, false)); got != 7 {
		t.Fatalf("public ports: %d", got)
	}
	if got := len(Ports(s, true)); got != 9 {
		t.Fatalf("all ports: %d", got)
	}
	s.Nodes["hy2"].Port = 20001
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if len(Ports(s, false)) != 6 {
		t.Fatal("primary UDP duplicated inside hop range")
	}
	// Same numeric port with distinct transports is safe, including internals.
	s.Nodes["hy2"].Port = s.FallbackPort
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	s.Nodes["reality"].Enabled = false
	s.Nodes["anytls"].Enabled = false
	s.FallbackPort = s.Nodes["ws"].Port
	if err := Validate(s); err != nil {
		t.Fatal("inactive fallback should not occupy a port:", err)
	}
}

func TestCloneIsolationAndNil(t *testing.T) {
	if Clone(nil) != nil || Ports(nil, true) != nil || NeedsCert(nil) || NeedsWeb(nil) || CertDomains(nil) != nil || EffectiveTarget(nil, "reality") != (Target{}) || EffectiveFingerprint(nil, nil) != "" {
		t.Fatal("nil handling")
	}
	s := validState(t)
	s.Nodes["reality"].Target = &Target{Mode: "self"}
	c := Clone(s)
	c.Nodes["reality"].Name = "changed"
	c.Nodes["reality"].Target.Mode = "external"
	delete(c.Nodes, "ws")
	if s.Nodes["reality"].Name == "changed" || s.Nodes["reality"].Target.Mode != "self" || s.Nodes["ws"] == nil {
		t.Fatal("clone shares mutable state")
	}
	if Clone(&State{}).Nodes != nil {
		t.Fatal("nil map changed")
	}
}

func TestPaths(t *testing.T) {
	p := PathsAt("")
	if p.Etc != "/etc/vpskit" || p.Data != "/var/lib/vpskit" || p.Lib != "/usr/local/lib/vpskit" || p.Self != "/usr/local/bin/vpskit" {
		t.Fatal(p)
	}
	root := t.TempDir()
	p = PathsAt(root)
	pairs := [][2]string{
		{p.State(), filepath.Join(root, "etc", "vpskit", "state.json")},
		{p.Applied(), filepath.Join(p.Etc, "applied-state.json")},
		{p.Config(), filepath.Join(p.Etc, "server.json")},
		{p.Cert(), filepath.Join(p.Etc, "tls", "fullchain.pem")},
		{p.Key(), filepath.Join(p.Etc, "tls", "privkey.pem")},
		{p.Core(), filepath.Join(p.Lib, "sing-box")}, {p.Exports(), filepath.Join(p.Data, "exports")},
	}
	for _, pair := range pairs {
		if pair[0] != pair[1] {
			t.Fatalf("%q != %q", pair[0], pair[1])
		}
	}
}

func writeState(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadBlankTemplateAndBoundedJSON(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	data, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if data[len(data)-1] != '\n' {
		t.Fatal("missing trailing newline")
	}
	got, err := Load(writeState(t, data))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, s) {
		t.Fatal("template roundtrip mismatch")
	}
	if _, err := Encode(nil); err == nil {
		t.Fatal("encoded nil")
	}
	invalid := [][]byte{
		[]byte(`{"schema":2,"schema":1}`), []byte(`{"schema":2,"Schema":1}`),
		[]byte(`{"schema":2,"nodes":{"ws":{"enabled":true,"enabled":false}}}`),
		[]byte(`{"schema":2} {"schema":1}`), []byte(`{"ipv6":"false"}`), []byte(`{"ipv6":null}`),
		[]byte(`{"unknown":true}`), []byte(`null`), []byte(`[]`), []byte(``), []byte(`{`),
		bytes.Repeat([]byte(" "), maxStateBytes+1), append([]byte(`{"server":"`), 0xff),
		[]byte(strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34)),
	}
	for i, b := range invalid {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if _, err := Load(writeState(t, b)); err == nil {
				t.Fatal("accepted malformed/ambiguous JSON")
			}
		})
	}
}

// Python schema1 wrote no per-node target/fingerprint and could omit ipv6.
func TestPythonSchema1ReadAndNormalize(t *testing.T) {
	keyBytes, err := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().NewPrivateKey(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	private := base64.RawURLEncoding.EncodeToString(key.Bytes())
	public := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	document := fmt.Sprintf(`{
        "schema":1,"core_version":"1.14.7","server":"203.0.113.10","domain":"origin.example.com",
        "reality_mode":"self","external":{"server":"","port":443,"sni":""},
        "fingerprint":"chrome","fallback_port":24443,"ws_inner_port":10080,"certificate_mode":"cloudflare","email":"",
        "nodes":{
            "reality":{"enabled":true,"name":"VPS-REALITY","port":443,"uuid":"d2066806-6a23-4f14-8ff9-6bfcb713a6e9","private_key":%q,"public_key":%q,"short_id":"0123456789abcdef"},
            "anytls":{"enabled":true,"name":"VPS-ANYTLS","port":9443,"password":"abcdefghijklmnopqrstuvwx","private_key":%q,"public_key":%q,"short_id":"fedcba9876543210"},
            "ws":{"enabled":true,"name":"VPS-WS","port":8443,"uuid":"e3c06103-7493-4c3a-b4de-c7dddef07b0c","host":"ws.example.com","path":"/abc_123-def","cdn":false},
            "hy2":{"enabled":true,"name":"VPS-HY2","port":443,"password":"zyxwvutsrqponmlkjihgfedc","hop":"","hop_seconds":30,"obfs":"none","obfs_password":"0123456789abcdefghijklmn"}
        }}
    `, private, public, private, public)
	s, err := Load(writeState(t, append([]byte{0xef, 0xbb, 0xbf}, []byte(document)...)))
	if err != nil {
		t.Fatal(err)
	}
	if s.Schema != 1 || s.IPv6 {
		t.Fatal("load changed legacy schema/default")
	}
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if s.Schema != 2 {
		t.Fatal("legacy schema not normalized")
	}
	data, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m["schema"] != float64(2) {
		t.Fatal("encoded old schema")
	}
}

func TestSelfOverrideFollowsStateSettings(t *testing.T) {
	s := validState(t)
	s.Nodes["anytls"].Target = &Target{Mode: "self", Server: "127.0.0.1", Port: s.FallbackPort, SNI: s.Domain}
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	s.FallbackPort = 24444
	s.Domain = "new-origin.example.com"
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	got := EffectiveTarget(s, "anytls")
	if got.Port != 24444 || got.SNI != s.Domain || got.Server != "127.0.0.1" {
		t.Fatalf("stale target: %+v", got)
	}
}
