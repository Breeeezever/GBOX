package tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
)

func TestEnabledProtocolCombinations(t *testing.T) {
	for mask := 1; mask < 16; mask++ {
		t.Run(fmt.Sprintf("mask-%02d", mask), func(t *testing.T) {
			s := fixture(t)
			count := 0
			for i, kind := range model.Kinds {
				s.Nodes[kind].Enabled = mask&(1<<i) != 0
				if s.Nodes[kind].Enabled {
					count++
				}
			}
			if err := model.Validate(s); err != nil {
				t.Fatal(err)
			}
			server, err := core.Render(s, model.PathsAt(t.TempDir()))
			if err != nil {
				t.Fatal(err)
			}
			assertEqual(t, len(array(t, object(t, server)["inbounds"])), count, "server enabled count")
			exports, err := client.Render(s)
			if err != nil {
				t.Fatal(err)
			}
			outbounds := array(t, object(t, exports["sing-box.json"])["outbounds"])
			for _, kind := range model.Kinds {
				occurrences := 0
				for _, v := range outbounds {
					if asMap(t, v)["tag"] == s.Nodes[kind].Name {
						occurrences++
					}
				}
				want := 0
				if s.Nodes[kind].Enabled {
					want = 1
				}
				assertEqual(t, occurrences, want, kind+" exported count")
			}
			if count == 1 && s.Nodes["anytls"].Enabled {
				for _, kind := range model.Kinds {
					if strings.Contains(string(exports["mihomo.yaml"]), s.Nodes[kind].Name) {
						t.Error("AnyTLS-only mihomo contains a protocol node")
					}
				}
				for _, line := range strings.Split(string(exports["links.txt"]), "\n") {
					line = strings.TrimSpace(line)
					if line != "" && !strings.HasPrefix(line, "#") {
						t.Error("AnyTLS-only configuration produced a portable URI")
					}
				}
			}
		})
	}
}

func TestManagedTCPListenerConflictsAndDisabledReuse(t *testing.T) {
	cases := []struct {
		name string
		edit func(*model.State)
	}{
		{"fallback-public", func(s *model.State) { s.FallbackPort = 443 }},
		{"inner-public", func(s *model.State) { s.WSInnerPort = 9443 }},
		{"inner-fallback", func(s *model.State) { s.WSInnerPort = s.FallbackPort }},
		{"WS-public", func(s *model.State) { s.Nodes["ws"].Port = 443 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t)
			tc.edit(s)
			if err := model.Validate(s); err == nil {
				t.Error("accepted conflicting managed TCP listeners")
			}
			if _, err := core.Render(s, model.PathsAt(t.TempDir())); err == nil {
				t.Error("rendered conflicting managed listeners")
			}
		})
	}
	s := fixture(t)
	s.Nodes["anytls"].Enabled = false
	s.Nodes["anytls"].Port = 443
	if err := model.Validate(s); err != nil {
		t.Fatalf("disabled AnyTLS should not reserve TCP443: %v", err)
	}
}

func TestCertificateNamesFollowMixedNodeTargets(t *testing.T) {
	s := fixture(t)
	s.RealityMode = "external"
	s.Nodes["reality"].Target = &model.Target{Mode: "self"}
	s.Nodes["ws"].Host = "ws.example.com"
	if err := model.Validate(s); err != nil {
		t.Fatal(err)
	}
	if !model.NeedsCert(s) || !model.NeedsWeb(s) {
		t.Fatal("mixed self/WS topology lost local certificate/web requirement")
	}
	want := []string{"origin.example.com", "ws.example.com"}
	if got := model.CertDomains(s); !reflect.DeepEqual(got, want) {
		t.Errorf("certificate domains got %v want %v", got, want)
	}
	target := model.EffectiveTarget(s, "reality")
	assertEqual(t, target.Server, "127.0.0.1", "self loopback")
	assertEqual(t, target.Port, s.FallbackPort, "self fallback")
	exports, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	out := named(t, array(t, object(t, exports["sing-box.json"])["outbounds"]), "tag", s.Nodes["reality"].Name)
	assertEqual(t, asMap(t, out["tls"])["server_name"], s.Domain, "self client SNI")
	p := model.PathsAt(t.TempDir())
	raw, err := core.Render(s, p)
	if err != nil {
		t.Fatal(err)
	}
	hy2 := named(t, array(t, object(t, raw)["inbounds"]), "type", "hysteria2")
	tls := asMap(t, hy2["tls"])
	assertEqual(t, tls["certificate_path"], p.Cert(), "core cert path")
	assertEqual(t, tls["key_path"], p.Key(), "core key path")
}
