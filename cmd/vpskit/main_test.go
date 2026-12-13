package main

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"vpskit/internal/model"
)

func TestFlagsAfterBackupFilename(t *testing.T) {
	f := fs("backup")
	secret := f.String("password-file", "", "")
	token := f.Bool("include-token", false, "")
	pos, e := parse(f, []string{"a file.backup", "--password-file", "secret file", "--include-token"})
	if e != nil || !reflect.DeepEqual(pos, []string{"a file.backup"}) || *secret != "secret file" || !*token {
		t.Fatalf("positional flags broken: %v %v", pos, e)
	}
	if _, e = parse(fs("bad"), []string{"--not-a-flag"}); e == nil {
		t.Fatal("unknown flag accepted")
	}
}

func TestWizardEnterPreservesCustomConfiguration(t *testing.T) {
	s, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server, s.Domain, s.CertificateMode = "192.0.2.10", "origin.example.com", "files"
	s.Nodes["reality"].Target = &model.Target{Mode: "external", Server: "target.example.net", SNI: "target.example.net", Port: 8443}
	s.Nodes["ws"].Host = s.Domain
	s.FallbackPort, s.WSInnerPort = 24444, 10081
	s.Nodes["reality"].ExternalPort = 20221
	s.Nodes["hy2"].Hop = "30000-30100"
	s.Nodes["hy2"].Obfs = "salamander"
	before := model.Clone(s)
	oldInput := input
	defer func() { input = oldInput }()
	input = bufio.NewReader(strings.NewReader(strings.Repeat("\n", 60)))
	got, err := wizard(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subscription != nil {
		t.Fatal("Enter silently enabled subscription")
	}
	if got.Nodes["reality"].ExternalPort != 20221 || got.Nodes["reality"].Target.Port != 8443 || got.Nodes["hy2"].Hop != "30000-30100" {
		t.Fatal("Enter reset existing target port or hopping range")
	}
	if got.FallbackPort != 24444 || got.WSInnerPort != 10081 || got.Nodes["hy2"].ObfsPassword != before.Nodes["hy2"].ObfsPassword {
		t.Fatal("Enter changed internal ports or obfuscation password")
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("wizard modified the running source state")
	}
}

func TestBooleanAnswersRejectTypos(t *testing.T) {
	oldInput := input
	defer func() { input = oldInput }()
	for _, tc := range []struct {
		text string
		want bool
	}{{"maybe\nyes\n", true}, {"是\n", true}, {"no\n", false}, {"否\n", false}, {"\n", true}} {
		input = bufio.NewReader(strings.NewReader(tc.text))
		if got := yes("test", true); got != tc.want {
			t.Fatalf("answer %q = %t", tc.text, got)
		}
	}
}
func TestInitRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.json")
	if e := initConfig([]string{"--out", path}); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = initConfig([]string{"--out", path}); e == nil {
		t.Fatal("overwrote credentials")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("existing credentials changed")
	}
}
func TestMenuEOFReturnsCancellation(t *testing.T) {
	old := input
	defer func() { input = old }()
	input = bufio.NewReader(strings.NewReader(""))
	if e := run(context.Background(), nil); e == nil {
		t.Fatal("EOF should cancel")
	}
}
func TestKernelFlockOwnerParser(t *testing.T) {
	records := "17: -> FLOCK ADVISORY WRITE 900 08:01:312 0 EOF\n18: POSIX ADVISORY WRITE 901 08:01:312 0 EOF\n19: FLOCK ADVISORY WRITE 902 08:01:313 0 EOF\n20: FLOCK ADVISORY WRITE 903 08:01:312 0 EOF\n"
	if pid := parseFlockOwner(records, 8, 1, 312); pid != 903 {
		t.Fatalf("kernel owner %d", pid)
	}
	if pid := parseFlockOwner(records, 8, 2, 312); pid != 0 {
		t.Fatal("matched wrong device")
	}
}

func TestHopBootFlagDoesNotAcceptImplicitLockBypass(t *testing.T) {
	for _, tc := range []struct {
		args []string
		boot bool
		bad  bool
	}{{nil, false, false}, {[]string{"--boot"}, true, false}, {[]string{"--boot=false"}, false, false}, {[]string{"boot"}, false, true}, {[]string{"--boot", "unexpected"}, false, true}, {[]string{"--unknown"}, false, true}} {
		boot, err := parseHopBoot(tc.args)
		if (err != nil) != tc.bad || boot != tc.boot {
			t.Fatalf("hop boot args %v = %t, %v", tc.args, boot, err)
		}
	}
}
