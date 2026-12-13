package client_test

import (
	"reflect"
	"testing"

	"vpskit/internal/model"
)

func TestPublicCADomainNATExports(t *testing.T) {
	s := fixture(t)
	s.CertificateMode = "cloudflare"
	s.RealityMode = "external"
	s.External = model.External{Server: "target.example.net", Port: 443, SNI: "target.example.net"}
	s.Nodes["ws"].Enabled = false
	s.Nodes["reality"].Port, s.Nodes["reality"].ExternalPort = 443, 24430
	s.Nodes["anytls"].Port, s.Nodes["anytls"].ExternalPort = 22123, 22123
	s.Nodes["hy2"].Port, s.Nodes["hy2"].ExternalPort = 443, 24430
	before := model.Clone(s)
	files := render(t, s)
	out := indexed(t, document(t, files, "sing-box.json"), "outbounds", "tag")
	proxies := indexed(t, document(t, files, "mihomo.yaml"), "proxies", "name")
	uri := links(t, files)
	hy2 := out[s.Nodes["hy2"].Name]
	equal(t, hy2["server"], s.Server)
	equal(t, hy2["server_port"], float64(24430))
	tls := hy2["tls"].(map[string]any)
	equal(t, tls["server_name"], s.Domain)
	for _, key := range []string{"certificate", "certificate_path", "certificate_public_key_sha256", "insecure"} {
		if _, ok := tls[key]; ok {
			t.Fatalf("public CA export retained custom trust or verification bypass: %s", key)
		}
	}
	m := proxies[s.Nodes["hy2"].Name]
	equal(t, m["server"], s.Server)
	equal(t, m["port"], float64(24430))
	equal(t, m["sni"], s.Domain)
	for _, key := range []string{"fingerprint", "skip-cert-verify", "ca", "ca-str"} {
		if _, ok := m[key]; ok {
			t.Fatalf("public CA Mihomo export retained custom trust or verification bypass: %s", key)
		}
	}
	u := uri[s.Nodes["hy2"].Name]
	if u == nil {
		t.Fatal("public CA HY2 share link missing")
	}
	equal(t, u.Hostname(), s.Server)
	equal(t, u.Port(), "24430")
	equal(t, u.Query().Get("sni"), s.Domain)
	if _, ok := u.Query()["insecure"]; ok {
		t.Fatal("HY2 URI disables verification")
	}
	for _, kind := range []string{"reality", "anytls"} {
		equal(t, out[s.Nodes[kind].Name]["tls"].(map[string]any)["server_name"], s.External.SNI)
	}
	if len(proxies) != 2 || len(uri) != 2 || proxies[s.Nodes["anytls"].Name] != nil {
		t.Fatal("client capability boundary changed")
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("export changed deployment state")
	}
}
