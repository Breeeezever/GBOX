package tests

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpskit/internal/core"
	"vpskit/internal/model"
)

// Exercise the production route and direct outbound with a local SOCKS ingress.
// Each destination must work in a control run before rejection can count as a pass.
func TestActualPrivateDestinationPolicy(t *testing.T) {
	binary := localBinary(t, "VPSKIT_SING_BOX")
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "private-echo") }))
	defer echo.Close()
	port := echo.Listener.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, address, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(buf[:n], address)
		}
	}()
	defer func() { udp.Close(); <-done }()
	udpPort := udp.LocalAddr().(*net.UDPAddr).Port
	for _, enforce := range []bool{false, true} {
		t.Run(fmt.Sprintf("enforce=%t", enforce), func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			raw, err := core.Render(fixture(t), p)
			if err != nil {
				t.Fatal(err)
			}
			config := object(t, raw)
			// Deterministic resolver fixture; no public DNS or hosts-file changes.
			config["dns"] = map[string]any{"servers": []any{map[string]any{"type": "hosts", "tag": "test-dns", "predefined": map[string]any{"private.example.test": []string{"127.0.0.1"}}}}}
			asMap(t, config["route"])["default_domain_resolver"] = "test-dns"
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := ln.Addr().String()
			listenPort := ln.Addr().(*net.TCPAddr).Port
			ln.Close()
			config["inbounds"] = []any{map[string]any{"type": "mixed", "listen": "127.0.0.1", "listen_port": listenPort}}
			asMap(t, config["log"])["level"] = "debug"
			if !enforce {
				asMap(t, config["route"])["rules"] = []any{}
			}
			file := filepath.Join(t.TempDir(), "server.json")
			putJSON(t, file, config)
			runCoreCommand(t, binary, "check", "-c", file)
			process := startCore(t, binary, t.TempDir(), "run", "-c", file)
			waitTCP(t, process, address)
			for _, host := range []string{"127.0.0.1", "private.example.test", "::ffff:127.0.0.1"} {
				t.Run(host, func(t *testing.T) {
					logStart := len(process.logs())
					body, err := fetchSOCKSHost(address, host, port, "/")
					if !enforce {
						if err != nil || body != "private-echo" {
							t.Fatalf("control failed: %v %q; %s", err, body, process.logs())
						}
					} else if err == nil || !waitPolicyRejection(process, logStart) {
						t.Fatalf("private destination was not rejected: %v %q; %s", err, body, process.logs())
					}
				})
			}
			for _, host := range []string{"127.0.0.1", "private.example.test"} {
				t.Run("udp/"+host, func(t *testing.T) {
					logStart := len(process.logs())
					received := udpSOCKSEcho(t, address, host, udpPort)
					if enforce && (received || !waitPolicyRejection(process, logStart)) {
						t.Fatalf("UDP private target not rejected; %s", process.logs())
					}
					if !enforce && !received {
						t.Fatalf("UDP control failed; %s", process.logs())
					}
				})
			}
		})
	}
}

// The child writes logs through a pipe; the SOCKS failure can arrive before the
// pipe reader catches up. Wait for evidence, never retry the actual connection.
func waitPolicyRejection(p *coreProcess, start int) bool {
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(p.logs()[start:], "ip_is_private=true => reject") {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func udpSOCKSEcho(t *testing.T, proxy, host string, port int) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxy, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	hello := make([]byte, 2)
	if _, err = io.ReadFull(c, hello); err != nil || hello[1] != 0 {
		t.Fatal("UDP greeting failed", err)
	}
	if _, err = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 4)
	if _, err = io.ReadFull(c, header); err != nil || header[1] != 0 {
		t.Fatal("UDP associate failed", err)
	}
	size := 4
	if header[3] == 4 {
		size = 16
	} else if header[3] != 1 {
		t.Fatal("unexpected relay address type")
	}
	relay := make([]byte, size+2)
	if _, err = io.ReadFull(c, relay); err != nil {
		t.Fatal(err)
	}
	addr := &net.UDPAddr{IP: net.IP(relay[:size]), Port: int(relay[size])<<8 | int(relay[size+1])}
	if addr.IP.IsUnspecified() {
		addr.IP = net.ParseIP("127.0.0.1")
	}
	u, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	packet := []byte{0, 0, 0}
	if ip := net.ParseIP(host).To4(); ip != nil {
		packet = append(append(packet, 1), ip...)
	} else {
		packet = append(append(packet, 3, byte(len(host))), []byte(host)...)
	}
	packet = append(packet, byte(port>>8), byte(port))
	packet = append(packet, []byte("gbox-private-udp")...)
	if err = u.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = u.Write(packet); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := u.Read(buf)
	if err != nil {
		if e, ok := err.(net.Error); ok && e.Timeout() {
			return false
		}
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(buf[:n]), "gbox-private-udp") {
		t.Fatal("unexpected UDP response")
	}
	return true
}
