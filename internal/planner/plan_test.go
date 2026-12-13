package planner

import (
	"reflect"
	"testing"
	"vpskit/internal/model"
)

func TestClassify(t *testing.T) {
	s, _ := model.New()
	s.Subscription, _ = model.NewSubscription()
	saved := model.Clone(s)
	for _, tc := range []struct {
		name   string
		change Change
		edit   func(*model.State)
	}{
		{"same", Unchanged, func(*model.State) {}},
		{"refresh", Subscription, func(s *model.State) { s.Subscription.IntervalHours = 15 }},
		{"rotate", Subscription, func(s *model.State) { s.Subscription, _ = model.NewSubscription() }},
		{"label", Exports, func(s *model.State) { s.Nodes["ws"].Name = "demo" }},
		{"combined", Exports, func(s *model.State) {
			s.Subscription.IntervalHours = 15
			s.Nodes["ws"].Fingerprint = "chrome"
			s.Nodes["ws"].Name = "demo"
		}},
		{"disable", Activate, func(s *model.State) { s.Subscription = nil }},
		{"domain", Activate, func(s *model.State) { s.Subscription.Domain = "sub.example.org" }},
		{"core", Activate, func(s *model.State) { s.CoreVersion = "1.14.10" }},
		{"server", Activate, func(s *model.State) { s.Server = "192.0.2.1" }},
		{"port+name", Activate, func(s *model.State) { s.Nodes["ws"].Port++; s.Nodes["ws"].Name = "demo" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := model.Clone(s)
			tc.edit(next)
			if got := Plan(s, next); got != tc.change {
				t.Fatal(got)
			}
			if !reflect.DeepEqual(s, saved) {
				t.Fatal("mutated source")
			}
		})
	}
}
