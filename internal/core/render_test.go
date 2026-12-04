package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"vpskit/internal/model"
)

func validState(t *testing.T) *model.State {
	t.Helper()
	s, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server = "203.0.113.10"
	s.Domain = "origin.example.com"
	s.Nodes["ws"].Host = "ws.example.com"
	return s
}

func renderedInbounds(t *testing.T, s *model.State) (map[string]map[string]any, map[string]any) {
	t.Helper()
	b, err := Render(s, model.PathsAt(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(b, &config); err != nil {
		t.Fatal(err)
	}
	inbounds := map[string]map[string]any{}
	for _, raw := range config["inbounds"].([]any) {
		n := raw.(map[string]any)
		inbounds[n["tag"].(string)] = n
	}
	return inbounds, config
}

func TestRenderDefaults(t *testing.T) {
	s := validState(t)
	before := model.Clone(s)
	p := model.PathsAt(t.TempDir())
	b, err := Render(s, p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("Render mutated caller state")
	}
	again, err := Render(s, p)
	if err != nil || !bytes.Equal(b, again) {
		t.Fatal("Render is not deterministic")
	}
	var conf struct {
		Inbounds []map[string]any `json:"inbounds"`
		Route    map[string]any   `json:"route"`
	}
	if err := json.Unmarshal(b, &conf); err != nil {
		t.Fatal(err)
	}
	if len(conf.Inbounds) != 4 {
		t.Fatalf("got %d inbounds", len(conf.Inbounds))
	}
	for i, kind := range []string{"reality", "anytls", "ws", "hy2"} {
		n := conf.Inbounds[i]
		if n["tag"] != kind {
			t.Fatalf("inbound order: %v", n)
		}
		if kind == "ws" {
			if n["listen"] != "127.0.0.1" || n["listen_port"] != float64(s.WSInnerPort) || n["tls"] != nil {
				t.Fatal("WS must be cleartext on managed loopback port")
			}
			transport := n["transport"].(map[string]any)
			if transport["path"] != s.Nodes[kind].Path {
				t.Fatal("WS path mismatch")
			}
		} else if n["listen"] != "0.0.0.0" {
			t.Fatal("IPv4 must be default")
		}
		user := n["users"].([]any)[0].(map[string]any)
		if kind == "reality" {
			if user["flow"] != "xtls-rprx-vision" || user["uuid"] != s.Nodes[kind].UUID {
				t.Fatal("VLESS credentials or flow missing")
			}
		}
		if kind == "anytls" || kind == "hy2" {
			if user["password"] != s.Nodes[kind].Password {
				t.Fatal("password mismatch")
			}
		}
		if kind == "reality" || kind == "anytls" {
			tls := n["tls"].(map[string]any)
			reality := tls["reality"].(map[string]any)
			hs := reality["handshake"].(map[string]any)
			if tls["server_name"] != s.Domain || hs["server"] != "127.0.0.1" || hs["server_port"] != float64(s.FallbackPort) || reality["private_key"] != s.Nodes[kind].PrivateKey {
				t.Fatal("REALITY self target mismatch")
			}
		}
		if kind == "hy2" {
			tls := n["tls"].(map[string]any)
			if tls["certificate_path"] != p.Cert() || tls["key_path"] != p.Key() || tls["alpn"].([]any)[0] != "h3" || n["obfs"] != nil || n["up_mbps"] != nil || n["down_mbps"] != nil {
				t.Fatal("HY2 TLS/default congestion mismatch")
			}
		}
	}
	rules := conf.Route["rules"].([]any)
	if rules[0].(map[string]any)["action"] != "resolve" || conf.Route["default_domain_resolver"] != "system" {
		t.Fatal("resolve destinations before evaluating private addresses")
	}
	rule := rules[1].(map[string]any)
	if rule["action"] != "reject" || rule["ip_is_private"] != true || conf.Route["final"] != "direct" {
		t.Fatal("private destination rejection is required")
	}
	for _, secret := range []string{s.Nodes["reality"].PublicKey, s.Nodes["anytls"].PublicKey} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("server output must omit unused public keys")
		}
	}
}

func TestRenderTargetsAndOptions(t *testing.T) {
	s := validState(t)
	s.IPv6 = true
	s.RealityMode = "external"
	s.External = model.External{Server: "edge.example.net", Port: 443, SNI: "edge.example.net"}
	s.Nodes["anytls"].Target = &model.Target{Mode: "external", Server: "other.example.net", Port: 8443, SNI: "other.example.net"}
	s.Nodes["hy2"].Obfs = "salamander"
	s.Nodes["hy2"].ObfsPassword = "long-secret-salamander"
	s.Nodes["hy2"].Hop = "20000-20010"
	nodes, _ := renderedInbounds(t, s)
	for kind, want := range map[string]string{"reality": "edge.example.net", "anytls": "other.example.net"} {
		tls := nodes[kind]["tls"].(map[string]any)
		hs := tls["reality"].(map[string]any)["handshake"].(map[string]any)
		if tls["server_name"] != want || hs["server"] != want || nodes[kind]["listen"] != "::" {
			t.Fatalf("target override lost for %s", kind)
		}
	}
	hy := nodes["hy2"]
	if hy["obfs"].(map[string]any)["password"] != s.Nodes["hy2"].ObfsPassword || hy["listen_port"] != float64(443) || hy["server_ports"] != nil {
		t.Fatal("HY2 hop must not change server listener")
	}
	s.Nodes["anytls"].Target = &model.Target{Mode: "self"}
	nodes, _ = renderedInbounds(t, s)
	tls := nodes["anytls"]["tls"].(map[string]any)
	if tls["server_name"] != s.Domain {
		t.Fatal("per-node self target lost")
	}
	s.Nodes["ws"].Enabled = false
	nodes, _ = renderedInbounds(t, s)
	if len(nodes) != 3 || nodes["ws"] != nil {
		t.Fatal("disabled inbound rendered")
	}
}

func TestRenderRejectsInvalidState(t *testing.T) {
	if _, err := Render(nil, model.Paths{}); err == nil {
		t.Fatal("nil state accepted")
	}
	s := validState(t)
	s.Nodes["ws"].Path = "/bad\npath"
	if _, err := Render(s, model.Paths{}); err == nil {
		t.Fatal("invalid state accepted")
	}
	if !strings.Contains(s.Nodes["ws"].Path, "\n") {
		t.Fatal("invalid state was mutated")
	}
}
