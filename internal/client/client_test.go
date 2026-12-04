package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"vpskit/internal/client"
	"vpskit/internal/model"
)

func fixture(t *testing.T) *model.State {
	t.Helper()
	s, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server, s.Domain = "203.0.113.20", "edge.example.com"
	s.Nodes["ws"].Host = "ws.example.com"
	return s
}

func render(t *testing.T, s *model.State) map[string][]byte {
	t.Helper()
	files, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func document(t *testing.T, files map[string][]byte, name string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(files[name], &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return doc
}

func indexed(t *testing.T, doc map[string]any, listKey, nameKey string) map[string]map[string]any {
	t.Helper()
	list, ok := doc[listKey].([]any)
	if !ok {
		t.Fatalf("%s must be an array, got %#v", listKey, doc[listKey])
	}
	result := make(map[string]map[string]any, len(list))
	for _, item := range list {
		m := item.(map[string]any)
		name := m[nameKey].(string)
		if _, exists := result[name]; exists {
			t.Fatalf("duplicate %s: %s", nameKey, name)
		}
		result[name] = m
	}
	return result
}

func links(t *testing.T, files map[string][]byte) map[string]*url.URL {
	t.Helper()
	result := make(map[string]*url.URL)
	for _, line := range strings.Split(strings.TrimSpace(string(files["links.txt"])), "\n") {
		if line == "" {
			continue
		}
		u, err := url.Parse(line)
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := result[u.Fragment]; exists {
			t.Fatalf("duplicate link: %s", u.Fragment)
		}
		result[u.Fragment] = u
	}
	return result
}

func equal(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestRenderAllFourProtocolsAndPortableFallback(t *testing.T) {
	s := fixture(t)
	files := render(t, s)
	equal(t, len(files), 4)
	for _, name := range []string{"sing-box.json", "sing-box-outbounds.json", "mihomo.yaml", "links.txt"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("missing %s", name)
		}
		if !bytes.HasSuffix(files[name], []byte("\n")) {
			t.Fatalf("%s lacks final newline", name)
		}
	}
	outDoc := document(t, files, "sing-box-outbounds.json")
	out := indexed(t, outDoc, "outbounds", "tag")
	equal(t, len(out), 4)
	for kind, typ := range map[string]string{"reality": "vless", "anytls": "anytls", "ws": "vless", "hy2": "hysteria2"} {
		n := s.Nodes[kind]
		a := out[n.Name]
		equal(t, a["type"], typ)
		equal(t, a["server"], s.Server)
		equal(t, a["server_port"], float64(n.Port))
		tls := a["tls"].(map[string]any)
		equal(t, tls["enabled"], true)
		if kind == "reality" || kind == "anytls" {
			reality := tls["reality"].(map[string]any)
			equal(t, reality["enabled"], true)
			equal(t, reality["public_key"], n.PublicKey)
			equal(t, reality["short_id"], n.ShortID)
		}
		if kind == "ws" {
			transport := a["transport"].(map[string]any)
			equal(t, transport["type"], "ws")
			equal(t, transport["path"], n.Path)
			equal(t, transport["headers"].(map[string]any)["Host"], n.Host)
			equal(t, tls["server_name"], n.Host)
		}
		if kind == "hy2" {
			equal(t, tls["alpn"], []any{"h3"})
			equal(t, tls["server_name"], s.Domain)
		}
		if kind == "reality" || kind == "ws" {
			equal(t, a["uuid"], n.UUID)
		} else {
			equal(t, a["password"], n.Password)
		}
	}
	equal(t, out[s.Nodes["reality"].Name]["flow"], "xtls-rprx-vision")
	if _, ok := out[s.Nodes["anytls"].Name]["flow"]; ok {
		t.Fatal("AnyTLS contains VLESS flow")
	}
	full := document(t, files, "sing-box.json")
	fullOut := indexed(t, full, "outbounds", "tag")
	equal(t, len(fullOut), 6)
	for name, node := range out {
		equal(t, fullOut[name], node)
	}
	selector := fullOut["proxy"]
	equal(t, selector["default"], s.Nodes["reality"].Name)
	equal(t, selector["outbounds"], []any{s.Nodes["reality"].Name, s.Nodes["anytls"].Name, s.Nodes["ws"].Name, s.Nodes["hy2"].Name})
	equal(t, full["route"].(map[string]any)["final"], "proxy")
	inbound := full["inbounds"].([]any)[0].(map[string]any)
	equal(t, inbound["listen"], "127.0.0.1")
	equal(t, inbound["listen_port"], float64(2080))

	mihomo := document(t, files, "mihomo.yaml")
	proxies := indexed(t, mihomo, "proxies", "name")
	equal(t, len(proxies), 3)
	equal(t, mihomo["allow-lan"], false)
	equal(t, mihomo["rules"], []any{"MATCH,PROXY"})
	uri := links(t, files)
	equal(t, len(uri), 3)
	for _, kind := range []string{"reality", "ws", "hy2"} {
		if proxies[s.Nodes[kind].Name] == nil || uri[s.Nodes[kind].Name] == nil {
			t.Fatalf("missing portable %s", kind)
		}
	}
	if proxies[s.Nodes["anytls"].Name] != nil || uri[s.Nodes["anytls"].Name] != nil {
		t.Fatal("AnyTLS leaked into portable exports")
	}
	for _, name := range []string{"mihomo.yaml", "links.txt"} {
		if bytes.Contains(files[name], []byte(s.Nodes["anytls"].Password)) {
			t.Fatalf("AnyTLS credentials in %s", name)
		}
	}
}

func TestRenderPerNodeTargetAndFingerprint(t *testing.T) {
	for _, globalMode := range []string{"self", "external"} {
		t.Run(globalMode, func(t *testing.T) {
			s := fixture(t)
			s.RealityMode = globalMode
			s.External = model.External{Server: "global.example.org", Port: 443, SNI: "global.example.org"}
			s.Nodes["reality"].Target = &model.Target{Mode: "external", Server: "upstream.example.net", Port: 8443, SNI: "cover.example.net"}
			s.Nodes["reality"].Fingerprint = "firefox"
			s.Nodes["anytls"].Target = &model.Target{Mode: "self"}
			s.Nodes["anytls"].Fingerprint = "safari"
			s.Nodes["ws"].Fingerprint = "edge"
			files := render(t, s)
			out := indexed(t, document(t, files, "sing-box-outbounds.json"), "outbounds", "tag")
			for kind, wantSNI := range map[string]string{"reality": "cover.example.net", "anytls": s.Domain, "ws": s.Nodes["ws"].Host} {
				n := s.Nodes[kind]
				a := out[n.Name]
				equal(t, a["server"], s.Server) // Camouflage target is not the proxy dial address.
				tls := a["tls"].(map[string]any)
				equal(t, tls["server_name"], wantSNI)
				equal(t, tls["utls"].(map[string]any)["fingerprint"], n.Fingerprint)
			}
			proxy := indexed(t, document(t, files, "mihomo.yaml"), "proxies", "name")
			equal(t, proxy[s.Nodes["reality"].Name]["servername"], "cover.example.net")
			equal(t, proxy[s.Nodes["reality"].Name]["client-fingerprint"], "firefox")
			equal(t, proxy[s.Nodes["ws"].Name]["client-fingerprint"], "edge")
			uri := links(t, files)
			equal(t, uri[s.Nodes["reality"].Name].Query().Get("sni"), "cover.example.net")
			equal(t, uri[s.Nodes["reality"].Name].Query().Get("fp"), "firefox")
			equal(t, uri[s.Nodes["ws"].Name].Query().Get("fp"), "edge")
		})
	}
}

func TestRenderGlobalTargetAndFingerprintFallback(t *testing.T) {
	s := fixture(t)
	s.RealityMode = "external"
	s.External = model.External{Server: "cover.example.net", Port: 443, SNI: "sni.example.net"}
	s.Fingerprint = "firefox"
	files := render(t, s)
	out := indexed(t, document(t, files, "sing-box-outbounds.json"), "outbounds", "tag")
	for _, kind := range []string{"reality", "anytls"} {
		tls := out[s.Nodes[kind].Name]["tls"].(map[string]any)
		equal(t, tls["server_name"], s.External.SNI)
		equal(t, tls["utls"].(map[string]any)["fingerprint"], s.Fingerprint)
	}
	proxy := indexed(t, document(t, files, "mihomo.yaml"), "proxies", "name")
	equal(t, proxy[s.Nodes["reality"].Name]["servername"], s.External.SNI)
	equal(t, proxy[s.Nodes["ws"].Name]["client-fingerprint"], s.Fingerprint)
	equal(t, links(t, files)[s.Nodes["reality"].Name].Query().Get("sni"), s.External.SNI)
}

func TestRenderIPv6AndCDN(t *testing.T) {
	for _, cdn := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "cdn"}[cdn], func(t *testing.T) {
			s := fixture(t)
			s.Server, s.IPv6 = "2001:db8::20", true
			s.Nodes["ws"].CDN = cdn
			files := render(t, s)
			out := indexed(t, document(t, files, "sing-box-outbounds.json"), "outbounds", "tag")
			proxy := indexed(t, document(t, files, "mihomo.yaml"), "proxies", "name")
			uri := links(t, files)
			for _, kind := range []string{"reality", "ws", "hy2"} {
				want := s.Server
				if kind == "ws" && cdn {
					want = s.Nodes[kind].Host
				}
				name := s.Nodes[kind].Name
				equal(t, out[name]["server"], want)
				equal(t, proxy[name]["server"], want)
				equal(t, uri[name].Hostname(), want)
				if want == s.Server && !strings.HasPrefix(uri[name].Host, "[2001:db8::20]:") {
					t.Fatal("IPv6 URI authority is not bracketed")
				}
			}
		})
	}
}

func TestRenderURIRoundTrip(t *testing.T) {
	s := fixture(t)
	s.Nodes["hy2"].Password = "p@ss:/?+#%&=中文"
	s.Nodes["hy2"].Obfs, s.Nodes["hy2"].ObfsPassword = "salamander", "obfs@:/?+#%&=中文"
	s.Nodes["hy2"].Name = "香港 / #?+&% HY2"
	s.Nodes["ws"].Name = "WS / #?+&% 中文"
	s.Nodes["ws"].Path = "/ws/path-ed_2048/test"
	files := render(t, s)
	uri := links(t, files)
	hy2 := uri[s.Nodes["hy2"].Name]
	equal(t, hy2.Scheme, "hysteria2")
	equal(t, hy2.User.Username(), s.Nodes["hy2"].Password)
	if _, present := hy2.User.Password(); present {
		t.Fatal("password was split at colon")
	}
	equal(t, hy2.Query().Get("obfs-password"), s.Nodes["hy2"].ObfsPassword)
	equal(t, hy2.Fragment, s.Nodes["hy2"].Name)
	ws := uri[s.Nodes["ws"].Name]
	equal(t, ws.User.Username(), s.Nodes["ws"].UUID)
	equal(t, ws.Query().Get("path"), s.Nodes["ws"].Path)
	equal(t, len(ws.Query()), 7)
	if bytes.Contains(files["links.txt"], []byte("中文")) {
		t.Fatal("URI includes unescaped Unicode")
	}
}

func TestRenderHY2HopAndObfuscation(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "off", true: "on"}[enabled], func(t *testing.T) {
			s := fixture(t)
			n := s.Nodes["hy2"]
			if enabled {
				n.Hop, n.HopSeconds, n.Obfs, n.ObfsPassword = "20000-20100", 45, "salamander", "a-safe-obfs-password"
			}
			files := render(t, s)
			a := indexed(t, document(t, files, "sing-box-outbounds.json"), "outbounds", "tag")[n.Name]
			p := indexed(t, document(t, files, "mihomo.yaml"), "proxies", "name")[n.Name]
			u := links(t, files)[n.Name]
			if enabled {
				if _, ok := a["server_port"]; ok {
					t.Fatal("HY2 hop retains conflicting server_port")
				}
				equal(t, a["server_ports"], []any{"20000:20100"})
				equal(t, a["hop_interval"], "45s")
				equal(t, a["obfs"].(map[string]any)["password"], n.ObfsPassword)
				equal(t, p["ports"], n.Hop)
				equal(t, p["hop-interval"], "45")
				equal(t, p["obfs"], n.Obfs)
				equal(t, p["obfs-password"], n.ObfsPassword)
				equal(t, u.Query().Get("mport"), n.Hop)
				equal(t, u.Query().Get("obfs"), n.Obfs)
			} else {
				equal(t, a["server_port"], float64(n.Port))
				for _, key := range []string{"server_ports", "hop_interval", "obfs"} {
					if _, ok := a[key]; ok {
						t.Fatalf("unexpected %s", key)
					}
				}
				for _, key := range []string{"ports", "hop-interval", "obfs", "obfs-password"} {
					if _, ok := p[key]; ok {
						t.Fatalf("unexpected %s", key)
					}
				}
				equal(t, u.Query().Get("mport"), "")
				equal(t, u.Query().Get("obfs"), "")
			}
		})
	}
}

func TestRenderAnyTLSOnlyAndDisabledNodes(t *testing.T) {
	s := fixture(t)
	for kind, n := range s.Nodes {
		n.Enabled = kind == "anytls"
	}
	files := render(t, s)
	out := indexed(t, document(t, files, "sing-box-outbounds.json"), "outbounds", "tag")
	equal(t, len(out), 1)
	if out[s.Nodes["anytls"].Name] == nil {
		t.Fatal("missing AnyTLS")
	}
	mihomo := document(t, files, "mihomo.yaml")
	equal(t, len(indexed(t, mihomo, "proxies", "name")), 0)
	group := mihomo["proxy-groups"].([]any)[0].(map[string]any)
	equal(t, group["proxies"], []any{"REJECT"})
	equal(t, len(files["links.txt"]), 0)
}

func TestRenderSecureAndNoPrivateKeyDisclosure(t *testing.T) {
	s := fixture(t)
	files := render(t, s)
	var inspect func(any)
	inspect = func(value any) {
		switch x := value.(type) {
		case map[string]any:
			for key, value := range x {
				switch key {
				case "insecure", "skip-cert-verify", "allowInsecure", "private_key", "handshake":
					t.Fatalf("unexpected client key %s", key)
				}
				inspect(value)
			}
		case []any:
			for _, value := range x {
				inspect(value)
			}
		}
	}
	for name, content := range files {
		for _, kind := range []string{"reality", "anytls"} {
			if bytes.Contains(content, []byte(s.Nodes[kind].PrivateKey)) {
				t.Fatalf("%s discloses private key", name)
			}
		}
		if name != "links.txt" {
			inspect(document(t, files, name))
		}
	}
	for _, u := range links(t, files) {
		for _, key := range []string{"insecure", "allowInsecure", "skip-cert-verify"} {
			if u.Query().Has(key) {
				t.Fatalf("insecure URI parameter %s", key)
			}
		}
	}
}

func TestRenderDeterministicWithoutStateMutation(t *testing.T) {
	s := fixture(t)
	s.Schema = 1
	before := model.Clone(s)
	one := render(t, s)
	two := render(t, s)
	equal(t, one, two)
	equal(t, s, before)
}

func TestRenderRejectsInvalidState(t *testing.T) {
	if files, err := client.Render(nil); err == nil || files != nil {
		t.Fatal("nil state accepted")
	}
	s := fixture(t)
	s.Nodes["hy2"].Port = 70000
	if files, err := client.Render(s); err == nil || files != nil {
		t.Fatal("invalid port accepted")
	}
	s = fixture(t)
	s.Nodes["hy2"].Hop = "50000-40000"
	if files, err := client.Render(s); err == nil || files != nil {
		t.Fatal("invalid hop accepted")
	}
}

func TestRenderDisabledRealitySelectsNextEnabledNode(t *testing.T) {
	s := fixture(t)
	s.Nodes["reality"].Enabled = false
	files := render(t, s)
	full := document(t, files, "sing-box.json")
	out := indexed(t, full, "outbounds", "tag")
	equal(t, out["proxy"]["default"], s.Nodes["anytls"].Name)
	if _, exists := out[s.Nodes["reality"].Name]; exists {
		t.Fatal("disabled Reality is still exported")
	}
	equal(t, len(links(t, files)), 2)
	for name, data := range files {
		if bytes.Contains(data, []byte(s.Nodes["reality"].PublicKey)) {
			t.Fatalf("disabled Reality leaked into %s", name)
		}
	}
}

// TestRetainedCoreFingerprintCompatibility is opt-in. Both engines run only
// their configuration-check modes; no proxy listener or connection test starts.
// Invoke with VPSKIT_SING_BOX and/or VPSKIT_MIHOMO pointing to retained binaries.
func TestRetainedCoreFingerprintCompatibility(t *testing.T) {
	matrixCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	fingerprints := []string{"chrome", "firefox", "safari", "ios", "android", "edge", "randomized"}
	engines := []struct {
		name, variable string
		files          []string
	}{
		{"sing-box", "VPSKIT_SING_BOX", []string{"sing-box.json", "sing-box-outbounds.json"}},
		{"mihomo", "VPSKIT_MIHOMO", []string{"mihomo.yaml"}},
	}
	for _, engine := range engines {
		t.Run(engine.name, func(t *testing.T) {
			binary := os.Getenv(engine.variable)
			if binary == "" {
				t.Skipf("set %s to opt into retained-core configuration checks", engine.variable)
			}
			binary, err := filepath.Abs(binary)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(binary)
			if err != nil {
				t.Fatalf("%s: %v", engine.variable, err)
			}
			if !info.Mode().IsRegular() {
				t.Fatalf("%s must name a regular executable file", engine.variable)
			}
			for _, fingerprint := range fingerprints {
				t.Run(fingerprint, func(t *testing.T) {
					if err := matrixCtx.Err(); err != nil {
						t.Fatalf("fingerprint matrix exceeded its two-minute bound: %v", err)
					}
					s := fixture(t)
					s.Server = "127.0.0.1"
					s.Fingerprint = fingerprint
					// Exercise the optional fields too: a native -t/check must
					// accept hopping intervals and salamander, not only JSON shape.
					s.Nodes["hy2"].Hop = "20000-20010"
					s.Nodes["hy2"].HopSeconds = 45
					s.Nodes["hy2"].Obfs = "salamander"
					s.Nodes["hy2"].ObfsPassword = "temporary-option-check-password"
					artifacts := render(t, s)
					for _, name := range engine.files {
						t.Run(name, func(t *testing.T) {
							directory := t.TempDir()
							config := filepath.Join(directory, name)
							if err := os.WriteFile(config, artifacts[name], 0600); err != nil {
								t.Fatal(err)
							}
							args := []string{"check", "-c", config}
							if engine.name == "mihomo" {
								args = []string{"-t", "-d", directory, "-f", config}
							}
							ctx, stop := context.WithTimeout(matrixCtx, 10*time.Second)
							defer stop()
							command := exec.CommandContext(ctx, binary, args...)
							command.Dir = directory
							command.WaitDelay = time.Second
							output, err := command.CombinedOutput()
							if err != nil {
								diagnostic := string(output)
								// Never include generated credentials in a failing test log.
								for _, node := range s.Nodes {
									for _, secret := range []string{node.UUID, node.Password, node.PrivateKey, node.PublicKey, node.ShortID, node.ObfsPassword} {
										if secret != "" {
											diagnostic = strings.ReplaceAll(diagnostic, secret, "[redacted]")
										}
									}
								}
								if len(diagnostic) > 8192 {
									diagnostic = diagnostic[:8192] + "\n[truncated]"
								}
								t.Fatalf("%s rejects fingerprint %q in %s: %v (context: %v)\n%s", engine.name, fingerprint, name, err, ctx.Err(), diagnostic)
							}
							t.Logf("%s accepts fingerprint %q in %s", engine.name, fingerprint, name)
						})
					}
				})
			}
		})
	}
}
