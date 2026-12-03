package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/platform"
)

func fixture(t *testing.T) *model.State {
	t.Helper()
	s, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server = "192.0.2.10"
	s.Domain = "origin.example.com"
	s.RealityMode = "self"
	s.CertificateMode = "files"
	s.External = model.External{Server: "www.microsoft.com", Port: 443, SNI: "www.microsoft.com"}
	for _, kind := range model.Kinds {
		n := s.Nodes[kind]
		if n == nil {
			t.Fatalf("New missing %s", kind)
		}
		n.Name = "acceptance-" + kind
	}
	s.Nodes["ws"].Host = s.Domain
	if err := model.Validate(s); err != nil {
		t.Fatalf("valid fixture: %v", err)
	}
	return s
}

func object(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return v
}

func array(t *testing.T, v any) []any {
	t.Helper()
	a, ok := v.([]any)
	if !ok {
		t.Fatalf("expected JSON array, got %T", v)
	}
	return a
}

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected JSON object, got %T", v)
	}
	return m
}

func named(t *testing.T, list []any, key, value string) map[string]any {
	t.Helper()
	for _, v := range list {
		m := asMap(t, v)
		if m[key] == value {
			return m
		}
	}
	t.Fatalf("missing %s=%q", key, value)
	return nil
}

func assertEqual(t *testing.T, got, want any, field string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: got %#v, want %#v", field, got, want)
	}
}

func assertSecure(t *testing.T, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		for k, value := range x {
			if (k == "insecure" || k == "skip-cert-verify") && value == true {
				t.Errorf("unsafe TLS field %s=true", k)
			}
			assertSecure(t, value)
		}
	case []any:
		for _, value := range x {
			assertSecure(t, value)
		}
	}
}

func TestDefaultPortsAndGeneratedListeners(t *testing.T) {
	s := fixture(t)
	want := map[string]int{"reality": 443, "anytls": 9443, "ws": 8443, "hy2": 443}
	for kind, port := range want {
		assertEqual(t, s.Nodes[kind].Port, port, kind+" port")
	}
	assertEqual(t, s.FallbackPort, 24443, "fallback port")
	assertEqual(t, s.WSInnerPort, 10080, "WS inner port")
	assertEqual(t, s.IPv6, false, "IPv6 default")
	for _, internal := range []bool{false, true} {
		seen := make(map[string]bool)
		for _, p := range model.Ports(s, internal) {
			key := fmt.Sprintf("%s/%d", strings.ToLower(p.Protocol), p.Number)
			if seen[key] {
				t.Errorf("duplicate listener in Ports(internal=%v): %s", internal, key)
			}
			seen[key] = true
		}
		for _, key := range []string{"tcp/443", "tcp/9443", "tcp/8443", "udp/443"} {
			if !seen[key] {
				t.Errorf("Ports(internal=%v) missing %s", internal, key)
			}
		}
	}
	raw, err := core.Render(s, model.PathsAt(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	server := object(t, raw)
	inbounds := array(t, server["inbounds"])
	assertEqual(t, len(inbounds), 4, "enabled inbounds")
	anytls := named(t, inbounds, "type", "anytls")
	assertEqual(t, anytls["listen_port"], float64(9443), "AnyTLS TCP port")
	hy2 := named(t, inbounds, "type", "hysteria2")
	assertEqual(t, hy2["listen_port"], float64(443), "HY2 UDP port")
	var ws map[string]any
	for _, v := range inbounds {
		n := asMap(t, v)
		if tr, ok := n["transport"].(map[string]any); ok && tr["type"] == "ws" {
			ws = n
		}
	}
	if ws == nil {
		t.Fatal("missing WS inbound")
	}
	assertEqual(t, ws["listen"], "127.0.0.1", "WS private bind")
	assertEqual(t, ws["listen_port"], float64(s.WSInnerPort), "WS private port")
	assertSecure(t, server)
}

func TestRejectTCP443ConflictAcrossGenerators(t *testing.T) {
	s := fixture(t)
	s.Nodes["anytls"].Port = s.Nodes["reality"].Port
	if err := model.Validate(s); err == nil {
		t.Error("model accepts VLESS and AnyTLS sharing TCP443")
	}
	if _, err := core.Render(s, model.PathsAt(t.TempDir())); err == nil {
		t.Error("core renderer accepts TCP443 collision")
	}
	if _, err := client.Render(s); err == nil {
		t.Error("client renderer accepts invalid server topology")
	}
}

func TestAnyTLSRealityExportAndSecretBoundary(t *testing.T) {
	s := fixture(t)
	before, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	exports, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sing-box.json", "sing-box-outbounds.json", "mihomo.yaml", "links.txt"} {
		if _, ok := exports[name]; !ok {
			t.Errorf("missing export %s", name)
		}
	}
	full := object(t, exports["sing-box.json"])
	out := named(t, array(t, full["outbounds"]), "tag", s.Nodes["anytls"].Name)
	assertEqual(t, out["type"], "anytls", "AnyTLS type")
	assertEqual(t, out["password"], s.Nodes["anytls"].Password, "AnyTLS password")
	assertEqual(t, out["server_port"], float64(9443), "AnyTLS export port")
	tls := asMap(t, out["tls"])
	assertEqual(t, tls["enabled"], true, "AnyTLS TLS")
	assertEqual(t, tls["server_name"], s.Domain, "AnyTLS SNI")
	reality := asMap(t, tls["reality"])
	assertEqual(t, reality["enabled"], true, "AnyTLS REALITY enabled")
	assertEqual(t, reality["public_key"], s.Nodes["anytls"].PublicKey, "AnyTLS public key")
	assertEqual(t, reality["short_id"], s.Nodes["anytls"].ShortID, "AnyTLS short ID")
	var outboundOnly any
	if err := json.Unmarshal(exports["sing-box-outbounds.json"], &outboundOnly); err != nil {
		t.Fatal(err)
	}
	if m, ok := outboundOnly.(map[string]any); ok {
		outboundOnly = m["outbounds"]
	}
	named(t, array(t, outboundOnly), "tag", s.Nodes["anytls"].Name)
	for _, name := range []string{"mihomo.yaml", "links.txt"} {
		if bytes.Contains(exports[name], []byte(s.Nodes["anytls"].Password)) {
			t.Errorf("%s leaks unsupported AnyTLS credentials", name)
		}
		if bytes.Contains(bytes.ToLower(exports[name]), []byte("anytls://")) {
			t.Errorf("%s contains unsupported AnyTLS URI", name)
		}
	}
	for name, data := range exports {
		for _, kind := range []string{"reality", "anytls"} {
			if bytes.Contains(data, []byte(s.Nodes[kind].PrivateKey)) {
				t.Errorf("%s leaks %s private key", name, kind)
			}
		}
		if bytes.Contains(data, []byte("skip-cert-verify: true")) {
			t.Errorf("%s disables TLS verification", name)
		}
	}
	assertSecure(t, full)
	after, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("client generation mutated source state")
	}
}

func TestPerNodeTargetFingerprintAndCDN(t *testing.T) {
	s := fixture(t)
	s.RealityMode = "external"
	s.Nodes["anytls"].Target = &model.Target{Mode: "external", Server: "www.cloudflare.com", Port: 443, SNI: "www.cloudflare.com"}
	s.Nodes["anytls"].Fingerprint = "firefox"
	s.Nodes["ws"].CDN = true
	s.Nodes["ws"].Host = "cdn.example.com"
	if err := model.Validate(s); err != nil {
		t.Fatal(err)
	}
	exports, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	list := array(t, object(t, exports["sing-box.json"])["outbounds"])
	for _, kind := range []string{"reality", "anytls"} {
		out := named(t, list, "tag", s.Nodes[kind].Name)
		tls := asMap(t, out["tls"])
		target := model.EffectiveTarget(s, kind)
		assertEqual(t, tls["server_name"], target.SNI, kind+" target SNI")
		utls := asMap(t, tls["utls"])
		assertEqual(t, utls["fingerprint"], model.EffectiveFingerprint(s, s.Nodes[kind]), kind+" fingerprint")
	}
	ws := named(t, list, "tag", s.Nodes["ws"].Name)
	assertEqual(t, ws["server"], s.Nodes["ws"].Host, "CDN endpoint")
	assertEqual(t, asMap(t, ws["tls"])["server_name"], s.Nodes["ws"].Host, "CDN SNI")
	raw, err := core.Render(s, model.PathsAt(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	in := named(t, array(t, object(t, raw)["inbounds"]), "type", "anytls")
	handshake := asMap(t, asMap(t, asMap(t, in["tls"])["reality"])["handshake"])
	target := model.EffectiveTarget(s, "anytls")
	assertEqual(t, handshake["server"], target.Server, "server target override")
	assertEqual(t, handshake["server_port"], float64(target.Port), "server target port")
}

func TestStateRoundTripCloneAndCredentialPersistence(t *testing.T) {
	s := fixture(t)
	copyState := model.Clone(s)
	copyState.Nodes["anytls"].Password = "changed-only-in-clone"
	if s.Nodes["anytls"].Password == copyState.Nodes["anytls"].Password {
		t.Fatal("Clone shares mutable Node")
	}
	raw, err := model.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := model.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := model.Validate(loaded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s, loaded) {
		t.Error("state round trip changed configuration or credentials")
	}
	original, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := client.Render(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original, restored) {
		t.Error("state round trip changed client artifacts")
	}
}

func TestDisabledNodesAndExternalOnlyCertificateBoundary(t *testing.T) {
	s := fixture(t)
	s.RealityMode = "external"
	s.Nodes["ws"].Enabled = false
	s.Nodes["hy2"].Enabled = false
	s.Domain = ""
	if err := model.Validate(s); err != nil {
		t.Fatal(err)
	}
	if model.NeedsCert(s) || model.NeedsWeb(s) {
		t.Error("external REALITY-only setup requires local cert/web")
	}
	if got := model.CertDomains(s); len(got) != 0 {
		t.Errorf("unexpected cert names %v", got)
	}
	raw, err := core.Render(s, model.PathsAt(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, len(array(t, object(t, raw)["inbounds"])), 2, "external-only inbounds")
	exports, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range array(t, object(t, exports["sing-box.json"])["outbounds"]) {
		n := asMap(t, out)
		if n["tag"] == s.Nodes["ws"].Name || n["tag"] == s.Nodes["hy2"].Name {
			t.Errorf("disabled node exported: %v", n["tag"])
		}
	}
}

func TestHopRulesMatchClientAndDoNotRewriteGlobalFirewall(t *testing.T) {
	s := fixture(t)
	s.Nodes["hy2"].Hop = "20000-20009"
	s.Nodes["hy2"].HopSeconds = 30
	if err := model.Validate(s); err != nil {
		t.Fatal(err)
	}
	rules, err := platform.HopRules(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"20000-20009", "443", "udp"} {
		if !strings.Contains(rules, token) {
			t.Errorf("hop rules missing %q: %s", token, rules)
		}
	}
	for _, forbidden := range []string{"flush ruleset", "tcp dport"} {
		if strings.Contains(strings.ToLower(rules), forbidden) {
			t.Errorf("unsafe hop rules contain %q", forbidden)
		}
	}
	exports, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	out := named(t, array(t, object(t, exports["sing-box.json"])["outbounds"]), "tag", s.Nodes["hy2"].Name)
	if _, exists := out["server_port"]; exists {
		t.Error("hopping HY2 must use server_ports rather than fixed server_port")
	}
	assertEqual(t, out["server_ports"], []any{"20000:20009"}, "HY2 hop range")
	assertEqual(t, out["hop_interval"], "30s", "HY2 hop interval")
}

func TestServiceTemplatesUseOwnedExecutable(t *testing.T) {
	p := model.PathsAt(t.TempDir())
	p.Self = filepath.ToSlash(p.Self)
	for _, init := range []string{"systemd", "openrc"} {
		t.Run(init, func(t *testing.T) {
			files, err := platform.ServiceFiles(p, init)
			if err != nil {
				t.Fatal(err)
			}
			var all strings.Builder
			for name, data := range files {
				all.WriteString(name)
				all.Write(data)
				all.WriteByte(10)
			}
			for _, token := range []string{"vpskit-core", "vpskit-web", p.Self, "serve", "renew"} {
				if !strings.Contains(all.String(), token) {
					t.Errorf("service templates missing %q", token)
				}
			}
			if strings.Contains(all.String(), "flush ruleset") {
				t.Error("service template rewrites global firewall")
			}
		})
	}
}
