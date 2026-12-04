package web

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vpskit/internal/model"
)

func testState(t *testing.T) (*model.State, model.Paths) {
	t.Helper()
	s, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	s.Server, s.Domain = "203.0.113.20", "edge.example.com"
	s.Nodes["ws"].Host, s.Nodes["ws"].Path = "ws.example.com", "/private-ws"
	return s, model.PathsAt(t.TempDir())
}

func writeFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

type testPair struct {
	cert, key []byte
	leaf      *x509.Certificate
}

func makePair(t *testing.T, serial int64, names []string, from, to time.Time, usages []x509.ExtKeyUsage, configure ...func(*x509.Certificate)) testPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages,
	}
	for _, change := range configure {
		change(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testPair{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), leaf}
}

func validPair(t *testing.T, serial int64) testPair {
	t.Helper()
	return makePair(t, serial, []string{"edge.example.com", "ws.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
}

func installPair(t *testing.T, p model.Paths, pair testPair) {
	t.Helper()
	writeFile(t, p.Cert(), pair.cert)
	writeFile(t, p.Key(), pair.key)
}

func getHandler(t *testing.T, s *model.State, p model.Paths) http.Handler {
	t.Helper()
	h, err := Handler(s, p)
	if err != nil {
		t.Fatal(err)
	}
	if managed, ok := h.(*handler); ok && managed.transport != nil {
		t.Cleanup(managed.transport.CloseIdleConnections)
	}
	return h
}

func request(h http.Handler, method, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, target, nil))
	return w
}

func TestHandlerDefaultSiteAndNoPrivateEndpoints(t *testing.T) {
	s, p := testState(t)
	h := getHandler(t, s, p)
	for _, target := range []string{"/", "/index.html"} {
		w := request(h, http.MethodGet, target)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Service available") {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body.String())
		}
		for _, secret := range []string{s.Nodes["anytls"].Password, s.Nodes["reality"].PrivateKey, s.Nodes["hy2"].Password} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("credential in default site")
			}
		}
	}
	if w := request(h, http.MethodHead, "/"); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("HEAD must not return a body")
	}
	for _, target := range []string{"/exports/links.txt", "/links.txt", "/state.json", "/running-state.json", "/applied-state.json", "/server.json", "/mihomo.yaml", "/cloudflare-token", "/tls/privkey.pem", "/.env", "/subscription", "/sub"} {
		if w := request(h, http.MethodGet, target); w.Code != 404 {
			t.Fatalf("private path %s returned %d", target, w.Code)
		}
	}
	if w := request(h, http.MethodPost, "/"); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatal("site accepted POST")
	}
}

func TestHandlerCustomSiteAndTraversal(t *testing.T) {
	s, p := testState(t)
	site := filepath.Join(p.Data, "site")
	writeFile(t, filepath.Join(site, "index.html"), []byte("custom home"))
	writeFile(t, filepath.Join(site, "assets", "main.css"), []byte("body{color:teal}"))
	writeFile(t, filepath.Join(site, "docs", "index.html"), []byte("documentation"))
	writeFile(t, filepath.Join(site, "links.txt"), []byte("secret export"))
	writeFile(t, filepath.Join(site, "state.json"), []byte("secret state"))
	writeFile(t, filepath.Join(site, "nested", "private.key"), []byte("secret key"))
	writeFile(t, filepath.Join(p.Data, "exports", "links.txt"), []byte("private subscription"))
	h := getHandler(t, s, p)
	for target, want := range map[string]string{"/": "custom home", "/assets/main.css": "body{color:teal}", "/docs/": "documentation"} {
		w := request(h, http.MethodGet, target)
		if w.Code != 200 || w.Body.String() != want {
			t.Fatalf("%s: %d %q", target, w.Code, w.Body.String())
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("missing nosniff")
		}
	}
	for _, target := range []string{"/assets/", "/links.txt", "/state.json", "/nested/private.key", "/../exports/links.txt", "/%2e%2e/exports/links.txt", "/assets/%2e%2e/%2e%2e/exports/links.txt", "/%5c..%5cexports%5clinks.txt", "/C:/Windows/win.ini", "/assets//main.css", "/links.txt.", "/state.json:main.css"} {
		w := request(h, http.MethodGet, target)
		if w.Code != 404 {
			t.Fatalf("unsafe path %s returned %d", target, w.Code)
		}
		if strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "private subscription") {
			t.Fatalf("%s disclosed private content", target)
		}
	}
}

func TestHandlerRejectsHardLinkedPrivateFiles(t *testing.T) {
	s, p := testState(t)
	private := filepath.Join(p.Data, "exports", "links.txt")
	writeFile(t, private, []byte("private subscription"))
	writeFile(t, p.State(), []byte("private state"))
	site := filepath.Join(p.Data, "site")
	if err := os.MkdirAll(site, 0700); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ source, name string }{{private, "innocent.html"}, {p.State(), "other.css"}} {
		if err := os.Link(item.source, filepath.Join(site, item.name)); err != nil {
			t.Skipf("hard links unavailable: %v", err)
		}
	}
	h := getHandler(t, s, p)
	for _, target := range []string{"/innocent.html", "/other.css"} {
		if w := request(h, http.MethodGet, target); w.Code != 404 {
			t.Fatalf("hard link %s returned %d", target, w.Code)
		}
	}
}

func TestHandlerRejectsSymlinks(t *testing.T) {
	s, p := testState(t)
	site := filepath.Join(p.Data, "site")
	writeFile(t, filepath.Join(site, "safe.html"), []byte("safe"))
	writeFile(t, filepath.Join(p.Data, "exports", "private.html"), []byte("secret"))
	if err := os.Symlink(filepath.Join(p.Data, "exports", "private.html"), filepath.Join(site, "outside.html")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(site, "safe.html"), filepath.Join(site, "inside.html")); err != nil {
		t.Fatal(err)
	}
	h := getHandler(t, s, p)
	for _, target := range []string{"/outside.html", "/inside.html"} {
		if w := request(h, http.MethodGet, target); w.Code != 404 {
			t.Fatalf("symlink %s returned %d", target, w.Code)
		}
	}
}

func backendPort(t *testing.T, address string) int {
	t.Helper()
	_, value, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestHandlerExactWSPathAndFixedBackend(t *testing.T) {
	s, p := testState(t)
	hits := make(chan *http.Request, 8)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- r.Clone(context.Background())
		_, _ = io.WriteString(w, "backend")
	}))
	defer backend.Close()
	s.WSInnerPort = backendPort(t, backend.Listener.Addr().String())
	h := getHandler(t, s, p)
	originalPath := s.Nodes["ws"].Path
	// Changes to caller state must not redirect an already-created handler.
	s.WSInnerPort = 1
	s.Nodes["ws"].Path = "/changed"
	r := httptest.NewRequest(http.MethodGet, originalPath+"?ed=2048", nil)
	r.Host = "attacker.example"
	r.Header.Set("X-Forwarded-For", "spoofed")
	r.Header.Set("Forwarded", "for=spoofed")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "backend" {
		t.Fatalf("proxy: %d %s", w.Code, w.Body.String())
	}
	select {
	case got := <-hits:
		if got.URL.Path != originalPath || got.URL.RawQuery != "ed=2048" || got.Host != "ws.example.com" {
			t.Fatalf("unexpected backend request: %s %s", got.Host, got.URL.String())
		}
		if strings.Contains(got.Header.Get("X-Forwarded-For"), "spoofed") || got.Header.Get("Forwarded") != "" {
			t.Fatal("spoofed forwarding header preserved")
		}
	case <-time.After(time.Second):
		t.Fatal("backend not contacted")
	}
	for _, target := range []string{originalPath + "/", originalPath + "/extra", "/private%2dws", "/x/../private-ws", "/changed"} {
		if w := request(h, http.MethodGet, target); w.Code != 404 {
			t.Fatalf("nonexact path %s returned %d", target, w.Code)
		}
	}
	select {
	case <-hits:
		t.Fatal("nonexact path contacted backend")
	default:
	}
}

func TestHandlerOpaqueBackendFailure(t *testing.T) {
	s, p := testState(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.WSInnerPort = backendPort(t, listener.Addr().String())
	_ = listener.Close()
	w := request(getHandler(t, s, p), http.MethodGet, s.Nodes["ws"].Path)
	if w.Code != 502 || w.Body.String() != "Bad gateway\n" {
		t.Fatalf("backend error disclosed details: %d %q", w.Code, w.Body.String())
	}
}

func echoBackend(t *testing.T) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	closed := make(chan struct{}, 8)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "upgrade required", 400)
			return
		}
		connection, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer connection.Close()
		defer func() { closed <- struct{}{} }()
		_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = buffer.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if buffer.Flush() != nil {
			return
		}
		_, _ = io.Copy(connection, buffer)
	}))
	t.Cleanup(backend.Close)
	return backend, closed
}

func upgrade(t *testing.T, connection net.Conn, path string) *bufio.Reader {
	t.Helper()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(connection, "GET %s HTTP/1.1\r\nHost: ws.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", path); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 101 {
		t.Fatalf("upgrade returned %d", response.StatusCode)
	}
	return reader
}

func checkEcho(t *testing.T, connection net.Conn, reader io.Reader) {
	t.Helper()
	if _, err := io.WriteString(connection, "bidirectional payload"); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, len("bidirectional payload"))
	if _, err := io.ReadFull(reader, data); err != nil {
		t.Fatal(err)
	}
	if string(data) != "bidirectional payload" {
		t.Fatalf("echo: %q", data)
	}
}

func TestHandlerWSBidirectionalUpgrade(t *testing.T) {
	s, p := testState(t)
	backend, closed := echoBackend(t)
	s.WSInnerPort = backendPort(t, backend.Listener.Addr().String())
	frontend := httptest.NewServer(getHandler(t, s, p))
	defer frontend.Close()
	connection, err := net.DialTimeout("tcp", frontend.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader := upgrade(t, connection, s.Nodes["ws"].Path)
	checkEcho(t, connection, reader)
	_ = connection.Close()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("backend WS leaked after client close")
	}
}

func TestCertificateCacheKeepsPreviousValidPairAndRotates(t *testing.T) {
	_, p := testState(t)
	first, second := validPair(t, 1), validPair(t, 2)
	installPair(t, p, first)
	cache, err := newCertificateCache(p, []string{"edge.example.com", "ws.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	assertSerial := func(want int64) {
		t.Helper()
		pair, err := cache.getCertificate(nil)
		if err != nil || pair.Leaf.SerialNumber.Int64() != want {
			t.Fatalf("serial %d: pair=%v err=%v", want, pair, err)
		}
	}
	assertSerial(1)
	writeFile(t, p.Cert(), second.cert) // New certificate with the previous key.
	assertSerial(1)
	writeFile(t, p.Key(), second.key)
	assertSerial(2)
	if err := os.Remove(p.Key()); err != nil {
		t.Fatal(err)
	}
	assertSerial(2)
	installPair(t, p, makePair(t, 3, []string{"wrong.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}))
	assertSerial(2)
	expired := makePair(t, 4, []string{"edge.example.com", "ws.example.com"}, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	installPair(t, p, expired)
	assertSerial(2)
	writeFile(t, p.Cert(), []byte("not a certificate"))
	assertSerial(2)
	installPair(t, p, first)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := cache.getCertificate(nil); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	assertSerial(1)
}

func TestCertificateCacheRejectsInvalidStartupPairs(t *testing.T) {
	cases := []struct {
		name     string
		names    []string
		from, to time.Time
		usages   []x509.ExtKeyUsage
	}{
		{"expired", []string{"edge.example.com"}, time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{"future", []string{"edge.example.com"}, time.Now().Add(time.Hour), time.Now().Add(2 * time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{"wrong-domain", []string{"other.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{"client-only", []string{"edge.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			_, p := testState(t)
			installPair(t, p, makePair(t, 1, item.names, item.from, item.to, item.usages))
			if _, err := newCertificateCache(p, []string{"edge.example.com"}); err == nil {
				t.Fatal("invalid certificate accepted")
			}
		})
	}
	_, p := testState(t)
	if _, err := newCertificateCache(p, []string{"edge.example.com"}); err == nil {
		t.Fatal("missing certificate accepted")
	}
	first, second := validPair(t, 1), validPair(t, 2)
	installPair(t, p, first)
	writeFile(t, p.Key(), second.key)
	if _, err := newCertificateCache(p, []string{"edge.example.com"}); err == nil {
		t.Fatal("mismatched pair accepted")
	}
	writeFile(t, p.Cert(), make([]byte, maxTLSFileBytes+1))
	if _, err := newCertificateCache(p, nil); err == nil {
		t.Fatal("oversized file accepted")
	}
}

type bindRecord struct {
	network, requested string
	listener           net.Listener
}

func startTestServe(t *testing.T, s *model.State, p model.Paths, expected int) (context.CancelFunc, <-chan error, []bindRecord) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	records := make(chan bindRecord, expected)
	result := make(chan error, 1)
	go func() {
		result <- ServeWithListener(ctx, s, p, func(_ context.Context, network, address string) (net.Listener, error) {
			// Test seam always binds IPv4 loopback, even for production WS addresses.
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err == nil {
				records <- bindRecord{network, address, listener}
			}
			return listener, err
		})
	}()
	bound := make([]bindRecord, 0, expected)
	for len(bound) < expected {
		select {
		case record := <-records:
			bound = append(bound, record)
		case err := <-result:
			t.Fatalf("startup: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("server did not bind")
		}
	}
	return cancel, result, bound
}

func awaitStop(t *testing.T, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestServeVerifiedTLS13HTTP2AndCancellation(t *testing.T) {
	s, p := testState(t)
	pair := validPair(t, 1)
	installPair(t, p, pair)
	before := model.Clone(s)
	cancel, result, records := startTestServe(t, s, p, 2)
	if records[0].requested != "127.0.0.1:24443" || records[0].network != "tcp4" || records[1].requested != "0.0.0.0:8443" {
		t.Fatalf("wrong endpoints: %#v", records)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pair.leaf)
	for i, name := range []string{s.Domain, s.Nodes["ws"].Host} {
		address := records[i].listener.Addr().String()
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		}}
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		response, err := client.Get("https://" + name + "/")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.TLS == nil || response.TLS.Version != tls.VersionTLS13 || response.ProtoMajor != 2 {
			t.Fatalf("endpoint %d: expected verified TLS1.3+h2, got %s %#v", i, response.Proto, response.TLS)
		}
		transport.CloseIdleConnections()
	}
	// The fallback listener serves only the site, never the WS inner transport.
	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", records[0].listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: s.Domain, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(connection, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", s.Nodes["ws"].Path, s.Domain)
	response, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 404 {
		t.Fatalf("fallback proxy exposed: %d", response.StatusCode)
	}
	_ = response.Body.Close()
	_ = connection.Close()
	legacy, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", records[0].listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: s.Domain, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	if err == nil {
		_ = legacy.Close()
		t.Fatal("TLS1.2 accepted")
	}
	cancel()
	awaitStop(t, result)
	for _, record := range records {
		connection, err := net.DialTimeout("tcp4", record.listener.Addr().String(), 200*time.Millisecond)
		if err == nil {
			_ = connection.Close()
			t.Fatal("listener remained open after cancellation")
		}
	}
	if !reflect.DeepEqual(s, before) {
		t.Fatal("Serve changed caller state")
	}
}

func TestServeClosesHijackedWSConnections(t *testing.T) {
	s, p := testState(t)
	backend, closed := echoBackend(t)
	s.WSInnerPort = backendPort(t, backend.Listener.Addr().String())
	pair := validPair(t, 1)
	installPair(t, p, pair)
	cancel, result, records := startTestServe(t, s, p, 2)
	roots := x509.NewCertPool()
	roots.AddCert(pair.leaf)
	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", records[1].listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: s.Nodes["ws"].Host, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	reader := upgrade(t, connection, s.Nodes["ws"].Path)
	checkEcho(t, connection, reader)
	cancel()
	awaitStop(t, result)
	_ = connection.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("hijacked frontend remained open")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("hijacked backend remained open")
	}
}

func TestServePartialStartupFailureClosesEarlierListener(t *testing.T) {
	s, p := testState(t)
	installPair(t, p, validPair(t, 1))
	calls := 0
	var first net.Listener
	sentinel := errors.New("second listener unavailable")
	err := ServeWithListener(context.Background(), s, p, func(_ context.Context, _, _ string) (net.Listener, error) {
		calls++
		if calls == 2 {
			return nil, sentinel
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		first = listener
		return listener, err
	})
	if !errors.Is(err, sentinel) || calls != 2 {
		t.Fatalf("startup error: %v (%d calls)", err, calls)
	}
	if _, err := first.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("first listener leaked: %v", err)
	}
}

func TestServePerNodeSelfTargetAndIPv6BindingPlan(t *testing.T) {
	s, p := testState(t)
	s.RealityMode = "external"
	s.External = model.External{Server: "cover.example.net", Port: 443, SNI: "cover.example.net"}
	s.Nodes["reality"].Target = &model.Target{Mode: "self"}
	s.Nodes["anytls"].Target = &model.Target{Mode: "external", Server: "other.example.net", Port: 443, SNI: "other.example.net"}
	s.IPv6 = true
	installPair(t, p, validPair(t, 1))
	cancel, result, records := startTestServe(t, s, p, 2)
	if records[0].requested != "127.0.0.1:24443" || records[1].requested != "[::]:8443" || records[1].network != "tcp" {
		t.Fatalf("binding plan: %#v", records)
	}
	cancel()
	awaitStop(t, result)
}

func TestServeNoWebNeededAndCanceledContextDoNotListen(t *testing.T) {
	s, p := testState(t)
	s.Nodes["ws"].Enabled = false
	s.RealityMode = "external"
	s.External = model.External{Server: "cover.example.net", Port: 443, SNI: "cover.example.net"}
	never := func(context.Context, string, string) (net.Listener, error) {
		t.Error("unexpected listener")
		return nil, errors.New("must not listen")
	}
	if err := serve(context.Background(), s, p, never); err != nil {
		t.Fatal(err)
	}
	s, p = testState(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := serve(ctx, s, p, never); err != nil {
		t.Fatal(err)
	}
	if err := Serve(ctx, s, p); err != nil {
		t.Fatal(err)
	}
}

func TestHandlerAndServeRejectInvalidState(t *testing.T) {
	_, p := testState(t)
	if _, err := Handler(nil, p); err == nil {
		t.Fatal("nil handler state accepted")
	}
	if err := Serve(context.Background(), nil, p); err == nil {
		t.Fatal("nil server state accepted")
	}
	s, p := testState(t)
	s.Nodes["ws"].Path = "/../private"
	if _, err := Handler(s, p); err == nil {
		t.Fatal("unsafe WS path accepted")
	}
}

func TestServeLiveCertificateReloadRetainsValidPair(t *testing.T) {
	s, p := testState(t)
	first, second := validPair(t, 21), validPair(t, 22)
	installPair(t, p, first)
	cancel, result, records := startTestServe(t, s, p, 2)
	roots := x509.NewCertPool()
	roots.AddCert(first.leaf)
	roots.AddCert(second.leaf)
	serial := func(want int64) {
		t.Helper()
		connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", records[0].listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: s.Domain, MinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		if got := connection.ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != want {
			t.Fatalf("live certificate serial: got %d want %d", got, want)
		}
	}
	serial(21)
	writeFile(t, p.Cert(), second.cert)
	serial(21)
	writeFile(t, p.Key(), second.key)
	serial(22)
	if err := os.Remove(p.Cert()); err != nil {
		t.Fatal(err)
	}
	serial(22)
	cancel()
	awaitStop(t, result)
}

func TestCertificateCacheDoesNotServeExpiredCachedPair(t *testing.T) {
	_, p := testState(t)
	installPair(t, p, validPair(t, 1))
	cache, err := newCertificateCache(p, []string{"edge.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	expiredLeaf := *cache.current.Leaf
	expiredLeaf.NotAfter = time.Now().Add(-time.Minute)
	expiredPair := *cache.current
	expiredPair.Leaf = &expiredLeaf
	cache.current = &expiredPair
	if err := os.Remove(p.Key()); err != nil {
		t.Fatal(err)
	}
	if pair, err := cache.getCertificate(nil); err == nil || pair != nil {
		t.Fatal("expired cached certificate was served")
	}
}

type failingListener struct {
	net.Listener
	failure error
}

func (l failingListener) Accept() (net.Conn, error) { return nil, l.failure }

func TestServeUnexpectedListenerFailureStopsAllEndpoints(t *testing.T) {
	s, p := testState(t)
	installPair(t, p, validPair(t, 1))
	sentinel := errors.New("accept failed")
	var listeners []net.Listener
	err := ServeWithListener(context.Background(), s, p, func(_ context.Context, _, _ string) (net.Listener, error) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, listener)
		if len(listeners) == 1 {
			return failingListener{listener, sentinel}, nil
		}
		return listener, nil
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("lost listener error: %v", err)
	}
	for _, listener := range listeners {
		if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("listener leaked: %v", err)
		}
	}
}

func TestServeWithListenerRejectsNilFactoryAndInvalidCertificate(t *testing.T) {
	s, p := testState(t)
	if err := ServeWithListener(context.Background(), s, p, nil); err == nil {
		t.Fatal("nil listener factory accepted")
	}
	calls := 0
	err := ServeWithListener(context.Background(), s, p, func(context.Context, string, string) (net.Listener, error) {
		calls++
		return nil, errors.New("must not bind before certificate validation")
	})
	if err == nil || calls != 0 {
		t.Fatalf("startup without certificate: err=%v binds=%d", err, calls)
	}
}
