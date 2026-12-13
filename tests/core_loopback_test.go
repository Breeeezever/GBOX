package tests

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/web"
)

// All actual core processes are opt-in and restricted to a temporary loopback lab.
// The production private-address reject rule is removed ONLY from the in-memory
// test configuration so that the HTTP echo at 127.0.0.1 can be reached.
func TestActualCoreLoopback(t *testing.T) {
	actualCoreLoopback(t, false, false, false)
}

// The clients use unmodified exported public ports, forwarded to distinct local
// listeners. This is a user-space loopback lab, not a provider NAT acceptance.
func TestActualNATCoreLoopback(t *testing.T) {
	actualCoreLoopback(t, true, false, false)
}

func TestActualPrivateCANATCoreLoopback(t *testing.T) { actualCoreLoopback(t, true, true, false) }

// Separate local UDP forwards stand in for nft. This tests both clients with
// multiple ranges and a working handshake, not kernel rules or timed migration.
func TestActualMultiRangeCoreLoopback(t *testing.T) { actualCoreLoopback(t, false, false, true) }

func actualCoreLoopback(t *testing.T, nat, privateCA, hop bool) {
	singbox := localBinary(t, "VPSKIT_SING_BOX")
	mihomo := os.Getenv("VPSKIT_MIHOMO")
	if mihomo != "" {
		mihomo = localBinary(t, "VPSKIT_MIHOMO")
	}
	runCoreCommand(t, singbox, "version")
	p := model.PathsAt(t.TempDir())
	s := fixture(t)
	s.Server = "127.0.0.1"
	ports := make(map[int]bool)
	nextPort := func(network string) int {
		for {
			var port int
			if network == "udp" {
				listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = listener.LocalAddr().(*net.UDPAddr).Port
				listener.Close()
			} else {
				listener, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = listener.Addr().(*net.TCPAddr).Port
				listener.Close()
			}
			if !ports[port] {
				ports[port] = true
				return port
			}
		}
	}
	for _, kind := range model.Kinds {
		network := "tcp"
		if kind == "hy2" {
			network = "udp"
		}
		s.Nodes[kind].Port = nextPort(network)
	}
	if nat {
		for _, kind := range model.Kinds {
			network := "tcp"
			if kind == "hy2" {
				network = "udp"
			}
			n := s.Nodes[kind]
			n.ExternalPort = nextPort(network)
			startLoopbackPortForward(t, network, n.ExternalPort, n.Port)
		}
	}
	if hop {
		a, b := nextPort("udp"), nextPort("udp")
		if a > b {
			a, b = b, a
		}
		h := s.Nodes["hy2"]
		h.Hop = fmt.Sprintf("%d-%d,%d-%d", a, a, b, b)
		h.HopSeconds = 15
		startLoopbackPortForward(t, "udp", a, h.Port)
		startLoopbackPortForward(t, "udp", b, h.Port)
	}
	s.FallbackPort = nextPort("tcp")
	s.WSInnerPort = nextPort("tcp")
	if err := model.Validate(s); err != nil {
		t.Fatal(err)
	}
	caPEM := createLoopbackCertificate(t, p, s.Domain)
	if privateCA {
		s.HY2CA = string(caPEM)
	}
	caFile := filepath.Join(p.Etc, "test-ca.pem")
	put(t, caFile, caPEM)
	raw, err := core.Render(s, p)
	if err != nil {
		t.Fatal(err)
	}
	// First check the exact production renderer output, before lab-only changes.
	originalServer := filepath.Join(p.Etc, "generated-server.json")
	put(t, originalServer, raw)
	runCoreCommand(t, singbox, "check", "-c", originalServer)
	server := object(t, raw)
	for _, v := range array(t, server["inbounds"]) {
		asMap(t, v)["listen"] = "127.0.0.1"
	}
	asMap(t, server["route"])["rules"] = []any{}
	asMap(t, server["log"])["level"] = "debug"
	serverFile := filepath.Join(p.Etc, "loopback-server.json")
	putJSON(t, serverFile, server)
	runCoreCommand(t, singbox, "check", "-c", serverFile)
	serverProcess := startCore(t, singbox, p.Data, "run", "-c", serverFile)
	waitTCP(t, serverProcess, net.JoinHostPort("127.0.0.1", strconv.Itoa(s.WSInnerPort)))
	// Inject loopback binding into the exact production Serve implementation.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- web.ServeWithListener(ctx, s, p, func(c context.Context, network, address string) (net.Listener, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return (&net.ListenConfig{}).Listen(c, "tcp4", net.JoinHostPort("127.0.0.1", port))
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("web service cleanup: %v", err)
			}
		case <-time.After(8 * time.Second):
			t.Error("web service did not release listeners")
		}
	})
	waitTCP(t, nil, net.JoinHostPort("127.0.0.1", strconv.Itoa(s.FallbackPort)))
	waitTCP(t, nil, net.JoinHostPort("127.0.0.1", strconv.Itoa(s.Nodes["ws"].Port)))
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("invalid generated CA")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.FallbackPort)), &tls.Config{RootCAs: roots, ServerName: s.Domain, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatalf("self fallback verified TLS: %v", err)
	}
	negotiated := conn.ConnectionState()
	conn.Close()
	if negotiated.NegotiatedProtocol != "h2" || negotiated.Version != tls.VersionTLS13 {
		t.Fatal("self fallback did not negotiate verified TLS1.3+h2")
	}

	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "vpskit-loopback:"+r.URL.Path) }))
	t.Cleanup(echo.Close)
	echoPort := echo.Listener.Addr().(*net.TCPAddr).Port
	readyEcho := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ready") }))
	t.Cleanup(readyEcho.Close)
	readyPort := readyEcho.Listener.Addr().(*net.TCPAddr).Port
	exports, err := client.Render(s)
	if err != nil {
		t.Fatal(err)
	}
	scenarios := append([]string{}, model.Kinds...)
	if hop {
		scenarios = []string{"hy2"}
	}
	if privateCA {
		scenarios = append(scenarios, "hy2-wrong-ca", "hy2-wrong-name")
	}
	for _, scenario := range scenarios {
		kind := scenario
		if strings.HasPrefix(kind, "hy2-") {
			kind = "hy2"
		}
		t.Run("sing-box/"+scenario, func(t *testing.T) {
			config := object(t, exports["sing-box.json"])
			socksPort := nextPort("tcp")
			asMap(t, array(t, config["inbounds"])[0])["listen_port"] = socksPort
			// Force the tested native node; selector defaults cannot hide protocol bugs.
			asMap(t, config["route"])["final"] = s.Nodes[kind].Name
			for _, v := range array(t, config["outbounds"]) {
				n := asMap(t, v)
				if settings, ok := n["tls"].(map[string]any); ok {
					if !privateCA || n["type"] != "hysteria2" {
						settings["certificate_path"] = caFile
					}
				}
			}

			for _, v := range array(t, config["outbounds"]) {
				n := asMap(t, v)
				if n["type"] != "hysteria2" {
					continue
				}
				settings := n["tls"].(map[string]any)
				if scenario == "hy2-wrong-name" {
					settings["server_name"] = "wrong.example.invalid"
				}
				if scenario == "hy2-wrong-ca" {
					settings["certificate"] = strings.Split(strings.TrimSpace(string(createLoopbackCertificate(t, model.PathsAt(t.TempDir()), s.Domain))), "\n")
				}
			}
			assertSecure(t, config)
			file := filepath.Join(t.TempDir(), "client.json")
			putJSON(t, file, config)
			runCoreCommand(t, singbox, "check", "-c", file)
			process := startCore(t, singbox, t.TempDir(), "run", "-c", file)
			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
			waitTCP(t, process, address)
			path := "/" + kind
			body, err := fetchSOCKS(address, echoPort, path)
			if scenario != kind {
				want := "unknown authority"
				if scenario == "hy2-wrong-name" {
					want = "certificate is valid for"
				}
				// SOCKS failure can arrive just before the core flushes its error log.
				deadline := time.Now().Add(2 * time.Second)
				for err != nil && !strings.Contains(process.logs(), want) && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if err == nil || !strings.Contains(process.logs(), want) {
					t.Fatalf("expected TLS rejection %q, got %v; %s", want, err, process.logs())
				}
				return
			}
			if err != nil {
				t.Fatalf("%s echo through SOCKS: %v; %s", kind, err, process.logs())
			}
			if body != "vpskit-loopback:"+path {
				t.Fatalf("unexpected echo %q", body)
			}
		})
	}
	if mihomo == "" {
		t.Run("mihomo", func(t *testing.T) { t.Skip("set VPSKIT_MIHOMO for native mihomo check and three protocol connections") })
		return
	}
	runCoreCommand(t, mihomo, "-v")
	// Renderer emits YAML-compatible JSON, which is decoded without another module.
	originalMihomo := filepath.Join(p.Etc, "generated-mihomo.yaml")
	put(t, originalMihomo, exports["mihomo.yaml"])
	runCoreCommand(t, mihomo, "-t", "-d", t.TempDir(), "-f", originalMihomo)
	mihomoScenarios := []string{"reality", "ws", "hy2", "hy2-wrong-ca", "hy2-wrong-name"}
	if hop {
		mihomoScenarios = []string{"hy2"}
	}
	for _, scenario := range mihomoScenarios {
		t.Run("mihomo/"+scenario, func(t *testing.T) {
			kind := scenario
			if strings.HasPrefix(kind, "hy2-") {
				kind = "hy2"
			}
			config := object(t, exports["mihomo.yaml"])
			socksPort := nextPort("tcp")
			config["mixed-port"] = socksPort
			config["bind-address"] = "127.0.0.1"
			config["allow-lan"] = false
			config["external-controller"] = ""
			config["geo-auto-update"] = false
			config["log-level"] = "debug"
			config["dns"] = map[string]any{"enable": false}
			// In Mihomo 1.19.34 HY2 snapshots RootCAs while parsing, before
			// ApplyConfig replaces the global pool and loads custom-certifactes.
			// Pin the temporary ROOT (not leaf): its native verifier still
			// verifies the leaf signature, chain, time and DNS name. This affects
			// only this private-CA lab; production exports use system/public CAs.
			block, _ := pem.Decode(caPEM)
			caHash := sha256.Sum256(block.Bytes)
			if scenario == "hy2-wrong-ca" {
				caHash[0] ^= 0xff
			}
			for _, value := range array(t, config["proxies"]) {
				node := asMap(t, value)
				if node["type"] == "hysteria2" || node["network"] == "ws" {
					if !privateCA || scenario == "hy2-wrong-ca" || node["type"] != "hysteria2" {
						node["fingerprint"] = hex.EncodeToString(caHash[:])
					}
				}
				if scenario == "hy2-wrong-name" && node["type"] == "hysteria2" {
					node["sni"] = "wrong.example.invalid"
				}
			}

			config["rules"] = []string{fmt.Sprintf("DST-PORT,%d,DIRECT", readyPort), "MATCH," + s.Nodes[kind].Name}
			assertSecure(t, config)
			file := filepath.Join(t.TempDir(), "mihomo.yaml")
			putJSON(t, file, config)
			runCoreCommand(t, mihomo, "-t", "-d", t.TempDir(), "-f", file)
			process := startCore(t, mihomo, t.TempDir(), "-d", t.TempDir(), "-f", file)
			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
			waitTCP(t, process, address)
			// ApplyConfig creates listeners before tunnel.OnRunning. A listening
			// socket alone is not readiness; only retry a separate DIRECT echo.
			// Each actual protocol request below still gets exactly one attempt.
			waitMihomoForwarding(t, process, address, readyPort)
			body, err := fetchSOCKS(address, echoPort, "/mihomo-"+kind)
			if scenario != kind {
				want := "certificate fingerprints do not match"
				if scenario == "hy2-wrong-name" {
					want = "certificate is valid for"
				}
				if err == nil || !strings.Contains(process.logs(), want) {
					t.Fatalf("expected verified TLS rejection %q, got %v; %s", want, err, process.logs())
				}
				return
			}
			if err != nil {
				time.Sleep(200 * time.Millisecond)
				t.Fatalf("mihomo %s echo: %v; client: %s; server: %s", kind, err, process.logs(), serverProcess.logs())
			}
			if body != "vpskit-loopback:/mihomo-"+kind {
				t.Fatalf("unexpected echo %q", body)
			}
		})
	}
}

func waitMihomoForwarding(t *testing.T, p *coreProcess, address string, port int) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		select {
		case <-p.done:
			t.Fatalf("Mihomo exited before forwarding ready: %s", p.logs())
		default:
		}
		body, err := fetchSOCKS(address, port, "/ready")
		if err == nil && body == "ready" {
			return
		}
		last = err
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("Mihomo forwarding not ready: %v; %s", last, p.logs())
}

func localBinary(t *testing.T, key string) string {
	t.Helper()
	path := os.Getenv(key)
	if path == "" {
		t.Skip("set " + key + " to an existing local executable; no downloads are performed")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s sha256=%s", key, hex.EncodeToString(h.Sum(nil)))
	return path
}

func putJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	put(t, path, raw)
}

func createLoopbackCertificate(t *testing.T, p model.Paths, domain string) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "VPSKit temporary loopback CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{domain}, Subject: pkix.Name{CommonName: domain}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, p.Cert(), append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...))
	put(t, p.Key(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

type coreProcess struct {
	command *exec.Cmd
	done    chan struct{}
	mu      sync.Mutex
	output  strings.Builder
}

func (p *coreProcess) Write(data []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.output.Len() < 64<<10 {
		p.output.Write(data)
	}
	return len(data), nil
}
func (p *coreProcess) logs() string { p.mu.Lock(); defer p.mu.Unlock(); return p.output.String() }
func startCore(t *testing.T, binary, dir string, args ...string) *coreProcess {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary, args...)
	command.Dir = dir
	process := &coreProcess{command: command, done: make(chan struct{})}
	command.Stdout = process
	command.Stderr = process
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = command.Wait(); close(process.done) }()
	t.Cleanup(func() {
		select {
		case <-process.done:
			return
		default:
		}
		_ = command.Process.Kill()
		select {
		case <-process.done:
		case <-time.After(5 * time.Second):
			t.Errorf("child process did not terminate")
		}
	})
	return process
}
func runCoreCommand(t *testing.T, binary string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Dir = t.TempDir()
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("core command %v: %v: %s", args, err, out)
	}
	if len(args) > 0 && (args[0] == "version" || args[0] == "-v") {
		t.Log(strings.TrimSpace(string(out)))
	}
}
func waitTCP(t *testing.T, p *coreProcess, address string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if p != nil {
			select {
			case <-p.done:
				t.Fatalf("core exited before ready: %s", p.logs())
			default:
			}
		}
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	if p != nil {
		t.Fatalf("listener %s not ready: %s", address, p.logs())
	}
	t.Fatalf("listener %s not ready", address)
}
func fetchSOCKS(address string, port int, path string) (result string, problem error) {
	return fetchSOCKSHost(address, "127.0.0.1", port, path)
}

func fetchSOCKSHost(address, host string, port int, path string) (result string, problem error) {
	phase := "dial"
	defer func() {
		if problem != nil {
			problem = fmt.Errorf("%s: %w", phase, problem)
		}
	}()
	conn, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return "", err
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return "", err
	}
	phase = "greeting response"
	response := make([]byte, 2)
	if _, err := io.ReadFull(conn, response); err != nil {
		return "", err
	}
	if response[0] != 5 || response[1] != 0 {
		return "", fmt.Errorf("SOCKS negotiation %v", response)
	}
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil && !strings.Contains(host, ":") {
			request = append(append(request, 1), v4...)
		} else {
			request = append(append(request, 4), ip.To16()...)
		}
	} else {
		request = append(append(request, 3, byte(len(host))), []byte(host)...)
	}
	request = append(request, byte(port>>8), byte(port))
	if _, err := conn.Write(request); err != nil {
		return "", err
	}
	phase = "CONNECT response"
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", err
	}
	if header[1] != 0 {
		return "", fmt.Errorf("SOCKS CONNECT failed code %d", header[1])
	}
	length := 0
	switch header[3] {
	case 1:
		length = 4
	case 4:
		length = 16
	case 3:
		one := make([]byte, 1)
		if _, err := io.ReadFull(conn, one); err != nil {
			return "", err
		}
		length = int(one[0])
	default:
		return "", fmt.Errorf("SOCKS address type %d", header[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(length+2)); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", path, port); err != nil {
		return "", err
	}
	phase = "HTTP response"
	reply, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "", err
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(io.LimitReader(reply.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if reply.StatusCode != 200 {
		return "", fmt.Errorf("HTTP status %d", reply.StatusCode)
	}
	return string(body), nil
}
