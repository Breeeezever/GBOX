package model

import (
	"reflect"
	"strings"
	"testing"
)

func TestSubscriptionNATAndValidation(t *testing.T) {
	s := validState(t)
	sub, err := NewSubscription()
	if err != nil {
		t.Fatal(err)
	}
	s.Subscription = sub
	sub.Domain, sub.Port, sub.ExternalPort = "sub.example.com", 18443, 28443
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if got := SubscriptionBaseURL(s); got != "https://sub.example.com:28443/sub/"+sub.Token+"/" {
		t.Fatal(got)
	}
	if !NeedsWeb(s) || !NeedsCert(s) {
		t.Fatal("missing subscription lifecycle dependencies")
	}
	if !strings.Contains(strings.Join(CertDomains(s), " "), "sub.example.com") {
		t.Fatal("certificate misses subscription domain")
	}
	local, public := false, false
	for _, p := range Ports(s, false) {
		if p.Purpose == "subscription" && p.Number == 18443 {
			local = true
		}
	}
	for _, p := range PublicPorts(s) {
		if p.Purpose == "subscription" && p.Number == 28443 {
			public = true
		}
	}
	if !local || !public {
		t.Fatal("lost listener/ingress distinction")
	}
	for _, change := range []func(*State){
		func(s *State) { s.Subscription.Token = "short" },
		func(s *State) { s.Subscription.Domain = "bad/path" },
		func(s *State) { s.Subscription.Port = s.Nodes["reality"].Port },
		func(s *State) { s.Subscription.ExternalPort = ClientPort(s.Nodes["reality"]) },
		func(s *State) { s.Subscription.Port = 0 },
	} {
		bad := Clone(s)
		change(bad)
		before := Clone(bad)
		if err := Validate(bad); err == nil {
			t.Fatal("accepted invalid subscription")
		}
		if !reflect.DeepEqual(before, bad) {
			t.Fatal("invalid validation mutated caller")
		}
	}
}

func TestSharedSubscriptionNeedsReachableHTTPS(t *testing.T) {
	s := validState(t)
	s.Nodes["ws"].Enabled = false
	s.Subscription, _ = NewSubscription()
	s.Nodes["reality"].ExternalPort = 24430
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if _, port := SubscriptionEndpoint(s); port != 24430 {
		t.Fatal(port)
	}
	s.RealityMode = "external"
	s.External = External{Server: "www.example.com", Port: 443, SNI: "www.example.com"}
	if err := Validate(s); err == nil {
		t.Fatal("external REALITY has no local HTTPS fallback")
	}
	s.Subscription.Port = 8443
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	clone := Clone(s)
	clone.Subscription.Token = "changed"
	if s.Subscription.Token == clone.Subscription.Token {
		t.Fatal("subscription pointer was not cloned")
	}
}
