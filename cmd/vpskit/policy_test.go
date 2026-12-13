package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"vpskit/internal/model"
)

func TestMenuPreservesSubscriptionPortsAndConfirmsChanges(t *testing.T) {
	old := input
	defer func() { input = old }()
	s := nodeFixture(t)
	s.Nodes["ws"].Enabled = false
	for _, k := range []string{"reality", "anytls"} {
		s.Nodes[k].Target = &model.Target{Mode: "external", Server: "target.example.org", SNI: "target.example.org", Port: 443}
	}
	s.Subscription, _ = model.NewSubscription()
	s.Subscription.Port = 8443
	s.Subscription.ExternalPort = 28443
	input = bufio.NewReader(strings.NewReader("\n\n\n12\n"))
	if got := subscriptionMenuFlags(s); !reflect.DeepEqual(got, []string{"--interval-hours=12"}) {
		t.Fatal(got)
	}
	kept, err := subscriptionCandidate(s, "enable", "", -1, -1)
	if err != nil {
		t.Fatal(err)
	}
	if !confirmEndpoint(s, kept) {
		t.Fatal("unchanged endpoint prompted")
	}
	kept.Subscription.ExternalPort = 30443
	input = bufio.NewReader(strings.NewReader("\n"))
	if confirmEndpoint(s, kept) {
		t.Fatal("accepted endpoint change by default")
	}
	input = bufio.NewReader(strings.NewReader("-\n0\n0\n\n"))
	if got := subscriptionMenuFlags(s); !reflect.DeepEqual(got, []string{"--domain=", "--port=0", "--external-port=0"}) {
		t.Fatal(got)
	}
}
func TestQueryPolicyNeverReplaysJournal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.json")
	if err := os.WriteFile(path, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"status", "logs", "bbr", "doctor", "apply", "rotate"} {
		var w bytes.Buffer
		err := pendingPolicy(dir, cmd, []string{"status"}, &w)
		allow := cmd == "status" || cmd == "logs" || cmd == "bbr"
		if (err == nil) != allow || (w.Len() > 0) != allow {
			t.Fatal(cmd, err)
		}
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "untouched" {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"typo"}); err == nil || !strings.Contains(err.Error(), "未知命令") {
		t.Fatal(err)
	}
	old := input
	defer func() { input = old }()
	input = bufio.NewReader(strings.NewReader("0\n"))
	if err := run(context.Background(), []string{"menu"}); err != nil {
		t.Fatal(err)
	}
}
