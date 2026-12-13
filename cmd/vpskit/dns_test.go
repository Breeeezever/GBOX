package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestDomainCheckSeparatesCDNAndCertificateOnly(t *testing.T) {
	s := nodeFixture(t)
	s.Nodes["ws"].CDN = true
	lookup := func(_ context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip" {
			t.Fatal(network)
		}
		if name == s.Nodes["ws"].Host+"." {
			return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
		}
		return nil, errors.New("no A record")
	}
	rows, err := checkDNS(context.Background(), s, lookup)
	if err == nil || rows[1].Status != "unresolved" || rows[2].Status != "cdn" {
		t.Fatal(rows, err)
	}
	s.Nodes["reality"].Enabled = false
	s.Nodes["anytls"].Enabled = false
	rows, err = checkDNS(context.Background(), s, lookup)
	if err != nil || rows[1].Status != "certificate-only" {
		t.Fatal(rows, err)
	}
}
