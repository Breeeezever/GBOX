package model

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNATPortSpacesAndLegacyCompatibility(t *testing.T) {
	for _, schema := range []int{1, 2} {
		s := validState(t)
		s.Schema = schema
		legacy, err := Encode(s)
		if err != nil || bytes.Contains(legacy, []byte("external_port")) {
			t.Fatal("legacy state gained an explicit mapping", err)
		}
		if err = Validate(s); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(PublicPorts(s), Ports(s, false)) {
			t.Fatal("old state changed its public ports")
		}
		local := Ports(s, true)
		for i, k := range Kinds {
			s.Nodes[k].ExternalPort = 20221 + i
		}
		// TCP and UDP may share the same public number.
		s.Nodes["hy2"].ExternalPort = 20221
		if err = Validate(s); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(Ports(s, true), local) {
			t.Fatal("NAT mapping changed local listeners")
		}
		want := []Port{{"tcp", 20221, "reality"}, {"tcp", 20222, "anytls"}, {"tcp", 20223, "ws"}, {"udp", 20221, "hy2"}}
		if !reflect.DeepEqual(PublicPorts(s), want) {
			t.Fatalf("wrong ingress ports: %+v", PublicPorts(s))
		}
		raw, err := Encode(s)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "state.json")
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = Validate(loaded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(s, loaded) {
			t.Fatal("mapping was lost on disk")
		}
	}
}

func TestNATRejectsInvalidAndAmbiguousIngress(t *testing.T) {
	cases := []struct {
		name    string
		edit    func(*State)
		message string
	}{
		{"negative", func(s *State) { s.Nodes["reality"].ExternalPort = -1 }, "external_port"},
		{"too large", func(s *State) { s.Nodes["hy2"].ExternalPort = 65536 }, "external_port"},
		{"mapped TCP collision", func(s *State) { s.Nodes["reality"].ExternalPort = 20221; s.Nodes["anytls"].ExternalPort = 20221 }, "public tcp"},
		{"mapped and direct collision", func(s *State) { s.Nodes["reality"].ExternalPort = 9443 }, "public tcp"},
		{"local conflict still checked", func(s *State) { s.Nodes["reality"].Port = 9443; s.Nodes["reality"].ExternalPort = 20221 }, "port 9443 conflict"},
		{"CDN cannot infer origin rules", func(s *State) { s.Nodes["ws"].CDN = true; s.Nodes["ws"].ExternalPort = 2053 }, "CDN requires"},
		{"remapped hopping", func(s *State) { s.Nodes["hy2"].ExternalPort = 20221; s.Nodes["hy2"].Hop = "20000-20010" }, "hopping"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validState(t)
			tc.edit(s)
			before := Clone(s)
			if err := Validate(s); err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected %s: %v", tc.message, err)
			}
			if !reflect.DeepEqual(s, before) {
				t.Fatal("failed validation mutated state")
			}
		})
	}
	s := validState(t)
	s.Nodes["anytls"].Enabled = false
	s.Nodes["anytls"].ExternalPort = 443
	s.Nodes["hy2"].ExternalPort = s.Nodes["hy2"].Port
	s.Nodes["hy2"].Hop = "20000-20010"
	s.Nodes["ws"].CDN = true
	s.Nodes["ws"].ExternalPort = s.Nodes["ws"].Port
	if err := Validate(s); err != nil {
		t.Fatal("identity mappings/disabled nodes must remain supported", err)
	}
}

func TestNATTargetLoopUsesPublicIngress(t *testing.T) {
	for _, global := range []bool{false, true} {
		s := validState(t)
		s.Nodes["reality"].ExternalPort = 20221
		if global {
			s.RealityMode = "external"
			s.External = External{s.Server, 20221, "cover.example.net"}
		} else {
			s.Nodes["anytls"].Target = &Target{Mode: "external", Server: s.Server, Port: 20221, SNI: "cover.example.net"}
		}
		if err := Validate(s); err == nil || !strings.Contains(err.Error(), "loops") {
			t.Fatalf("missed public target loop: %v", err)
		}
		if global {
			s.External.Port = 443
		} else {
			s.Nodes["anytls"].Target.Port = 443
		}
		if err := Validate(s); err != nil {
			t.Fatal("unmapped public port is not a container-local listener", err)
		}
	}
}
