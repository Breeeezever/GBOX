package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"vpskit/internal/model"
)

type dnsCheck struct {
	Name      string       `json:"name"`
	Addresses []netip.Addr `json:"addresses"`
	Status    string       `json:"status"`
}

func domainCheck(ctx context.Context, s *model.State) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rows, err := checkDNS(ctx, s, net.DefaultResolver.LookupNetIP)
	if e := printView(rows); e != nil {
		return e
	}
	return err
}

// Only look up names from the operator's configuration. A certificate-only
// SAN can be valid without an A or AAAA record (DNS-01).
func checkDNS(ctx context.Context, s *model.State, lookup func(context.Context, string, string) ([]netip.Addr, error)) ([]dnsCheck, error) {
	resolve := func(name string) []netip.Addr {
		if ip, err := netip.ParseAddr(name); err == nil {
			return []netip.Addr{ip.Unmap()}
		}
		ips, err := lookup(ctx, "ip", name+".")
		if err != nil {
			return nil
		}
		for i := range ips {
			ips[i] = ips[i].Unmap()
		}
		return ips
	}
	reference := resolve(s.Server)
	rows := []dnsCheck{{s.Server, reference, "server"}}
	var err error
	if len(reference) == 0 {
		rows[0].Status = "unresolved"
		err = errors.New("节点地址解析失败")
	}
	sub, _ := model.SubscriptionEndpoint(s)
	ws := s.Nodes["ws"]
	for _, name := range model.CertDomains(s) {
		if name == s.Server {
			continue
		}
		row := dnsCheck{Name: name, Addresses: resolve(name), Status: "certificate-only"}
		switch {
		case ws.Enabled && ws.CDN && name == ws.Host:
			row.Status = "cdn"
		case name == sub:
			row.Status = "subscription"
		case name == s.Domain && ((s.Nodes["reality"].Enabled && model.EffectiveTarget(s, "reality").Mode == "self") || (s.Nodes["anytls"].Enabled && model.EffectiveTarget(s, "anytls").Mode == "self")):
			row.Status = "direct"
			if !slices.ContainsFunc(row.Addresses, func(ip netip.Addr) bool { return slices.Contains(reference, ip) }) {
				row.Status = "check-origin"
			}
		}
		if len(row.Addresses) == 0 && row.Status != "certificate-only" {
			row.Status = "unresolved"
			err = errors.New("至少一个入口域名未解析，请核对 DNS")
		}
		rows = append(rows, row)
	}
	if ctx.Err() != nil {
		return rows, ctx.Err()
	}
	return rows, err
}
