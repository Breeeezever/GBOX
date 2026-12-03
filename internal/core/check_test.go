package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpskit/internal/model"
)

func TestMain(m *testing.M) {
	if os.Getenv("VPSKIT_CORE_CHECK_HELPER") == "1" && len(os.Args) == 4 && os.Args[1] == "check" && os.Args[2] == "-c" {
		content, err := os.ReadFile(os.Args[3])
		if err != nil {
			os.Exit(7)
		}
		switch string(content) {
		case "ok":
			os.Exit(0)
		case "wait":
			time.Sleep(10 * time.Second)
			os.Exit(0)
		default:
			fmt.Fprint(os.Stderr, strings.Repeat("x", 128<<10)+"credential-do-not-echo")
			os.Exit(3)
		}
	}
	os.Exit(m.Run())
}

func TestCheck(t *testing.T) {
	t.Setenv("VPSKIT_CORE_CHECK_HELPER", "1")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(t.TempDir(), "config with spaces.json")
	if err := os.WriteFile(config, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Check(context.Background(), binary, config); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte("fail"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Check(context.Background(), binary, config); err == nil || strings.Contains(err.Error(), "credential") {
		t.Fatalf("bad check error: %v", err)
	}
	if err := os.WriteFile(config, []byte("wait"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if err := Check(ctx, binary, config); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline, got %v", err)
	}
	if err := Check(context.Background(), "", config); err == nil {
		t.Fatal("empty binary accepted")
	}
}

func TestProbeTLS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		version   uint16
		h2, trust bool
		sni       string
		want      bool
	}{
		{"verified-h2", tls.VersionTLS13, true, true, "127.0.0.1", true},
		{"untrusted", tls.VersionTLS13, true, false, "127.0.0.1", false},
		{"wrong-name", tls.VersionTLS13, true, true, "wrong.example", false},
		{"tls12", tls.VersionTLS12, true, true, "127.0.0.1", false},
		{"no-h2", tls.VersionTLS13, false, true, "127.0.0.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			server.EnableHTTP2 = tc.h2
			server.TLS = &tls.Config{MinVersion: tc.version, MaxVersion: tc.version}
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.StartTLS()
			defer server.Close()
			host, portText, _ := net.SplitHostPort(server.Listener.Addr().String())
			port, _ := strconv.Atoi(portText)
			target := model.Target{Server: host, Port: port, SNI: tc.sni}
			var roots *x509.CertPool
			if tc.trust {
				roots = x509.NewCertPool()
				roots.AddCert(server.Certificate())
			}
			err := probe(context.Background(), target, roots)
			if (err == nil) != tc.want {
				t.Fatalf("probe success=%v, want %v: %v", err == nil, tc.want, err)
			}
			if tc.name == "verified-h2" {
				if err := Probe(context.Background(), target); err == nil {
					t.Fatal("public Probe trusted a test CA")
				}
			}
		})
	}
}

func TestProbeCancellationAndValidation(t *testing.T) {
	if err := Probe(context.Background(), model.Target{Port: 443}); err == nil {
		t.Fatal("invalid target accepted")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := listener.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(io.Discard, c)
		}
	}()
	host, p, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(p)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	started := time.Now()
	if err := Probe(ctx, model.Target{Server: host, Port: port, SNI: "example.com"}); err == nil {
		t.Fatal("stalled TLS accepted")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("probe ignored caller deadline")
	}
	listener.Close()
	<-done
}
