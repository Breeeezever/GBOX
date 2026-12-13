package platform

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"vpskit/internal/model"
)

func TestNATPreflightInspectsLocalSocketsOnly(t *testing.T) {
	for _, port := range []int{443, 20221} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			m, f := testManager(t, "systemd")
			s := testState(t)
			s.Nodes["reality"].ExternalPort = 20221
			f.fn = func(name string, args []string) ([]byte, error) {
				if name == "ss" {
					return []byte(fmt.Sprintf("tcp LISTEN 0 128 0.0.0.0:%d 0.0.0.0:*", port)), nil
				}
				return nil, nil
			}
			err := m.Preflight(context.Background(), s)
			if (err != nil) != (port == 443) {
				t.Fatalf("local socket check at %d: %v", port, err)
			}
		})
	}
}

func TestNATLoopGuardDistinguishesInterfaceAndPublicPorts(t *testing.T) {
	cases := []struct {
		name, ip string
		port     int
		loop     bool
	}{
		{"public alias mapped", "203.0.113.1", 20221, true},
		{"public alias unmapped", "203.0.113.1", 443, false},
		{"local interface listener", "10.10.1.34", 443, true},
		{"local interface not listener", "10.10.1.34", 20221, false},
		{"different public target", "198.51.100.8", 20221, false},
		{"IPv4 mapped public alias", "::ffff:203.0.113.1", 20221, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, f := testManager(t, "systemd")
			s := testState(t)
			s.Nodes["reality"].ExternalPort = 20221
			s.Nodes["anytls"].Target = &model.Target{Mode: "external", Server: "target.example.net", Port: tc.port, SNI: "target.example.net"}
			f.fn = func(name string, args []string) ([]byte, error) {
				switch name {
				case "ip":
					return []byte("[{\"addr_info\":[{\"local\":\"10.10.1.34\"}]}]"), nil
				case "getent":
					return []byte(tc.ip + " STREAM target.example.net\n"), nil
				}
				return nil, nil
			}
			err := m.Preflight(context.Background(), s)
			if (err != nil) != tc.loop || err != nil && !strings.Contains(err.Error(), "loops") {
				t.Fatalf("loop guard: %v; want loop %t", err, tc.loop)
			}
		})
	}
}
