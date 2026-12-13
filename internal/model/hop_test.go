package model

import (
	"strings"
	"testing"
)

func TestHopRangesCombinedBudget(t *testing.T) {
	for _, bad := range []string{",", "20000-20001,", "20000-20003,20003-20007", "21000-21100,20000-20100", "1024-5119,5500-5501", "1024-1025,22-33", strings.Repeat("20000-20001,", 33)} {
		if _, err := HopRanges(bad); err == nil {
			t.Fatal(bad)
		}
	}
	s := validState(t)
	s.Nodes["hy2"].Hop = "02000-02002,3000-3003"
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if s.Nodes["hy2"].Hop != "2000-2002,3000-3003" || len(Ports(s, false)) != 11 || len(PublicPorts(s)) != 11 {
		t.Fatal("range normalization or listeners")
	}
	s.Subscription, _ = NewSubscription()
	s.Subscription.IntervalHours = 169
	if Validate(s) == nil {
		t.Fatal("invalid interval")
	}
	s.Subscription.IntervalHours = 1
	s.Subscription.Token += "\n"
	if Validate(s) == nil {
		t.Fatal("noncanonical token")
	}
}
