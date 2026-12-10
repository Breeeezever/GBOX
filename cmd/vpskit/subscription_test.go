package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"vpskit/internal/model"
)

func TestSubscriptionOfflineRoundTripAndRotation(t *testing.T) {
	s, _ := model.New()
	s.Server, s.Domain, s.Nodes["ws"].Host = "203.0.113.5", "edge.example.com", "ws.example.com"
	b, _ := model.Encode(s)
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input.json"), filepath.Join(dir, "output.json")
	if err := os.WriteFile(input, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"subscription", "enable", "--config", input, "--out", output, "--port", "18443", "--external-port", "28443", "--domain", "sub.example.com"}); err != nil {
		t.Fatal(err)
	}
	actual, err := model.Load(output)
	if err != nil {
		t.Fatal(err)
	}
	if actual.Subscription == nil || actual.Subscription.ExternalPort != 28443 {
		t.Fatal("missing subscription")
	}
	token := actual.Subscription.Token
	rotated, err := subscriptionCandidate(actual, "rotate", "", -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Subscription.Token == token || actual.Subscription.Token != token {
		t.Fatal("rotation did not preserve source")
	}
	disabled, err := subscriptionCandidate(rotated, "disable", "", -1, -1)
	if err != nil || disabled.Subscription != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(input)
	if string(old) != string(b) {
		t.Fatal("offline command changed source")
	}
}
