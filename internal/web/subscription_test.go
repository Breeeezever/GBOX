package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpskit/internal/client"
	"vpskit/internal/model"
)

func TestSubscriptionSharedAndDedicatedHTTPS(t *testing.T) {
	for _, dedicated := range []bool{false, true} {
		s, p := testState(t)
		s.Subscription, _ = model.NewSubscription()
		s.Subscription.Domain = s.Domain
		count := 2
		if dedicated {
			s.Subscription.Port = 18443
			s.Subscription.ExternalPort = 28443
			count = 3
		}
		b, _ := model.Encode(s)
		writeFile(t, p.Applied(), b)
		pair := validPair(t, 1)
		installPair(t, p, pair)
		cancel, result, records := startTestServe(t, s, p, count)
		roots := x509.NewCertPool()
		roots.AddCert(pair.leaf)
		record := records[0]
		if dedicated {
			record = records[2]
			if record.requested != "0.0.0.0:18443" {
				t.Fatal(record.requested)
			}
		}
		address := record.listener.Addr().String()
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: s.Domain, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		}}
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		response, err := client.Get("https://" + s.Domain + "/sub/" + s.Subscription.Token + "/sing-box.json")
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 200 || response.TLS == nil || response.ProtoMajor != 2 {
			t.Fatal("verified subscription HTTPS failed")
		}
		transport.CloseIdleConnections()
		cancel()
		awaitStop(t, result)
	}
}

func TestSubscriptionsAuthenticateAndFollowCommittedState(t *testing.T) {
	s, p := testState(t)
	s.Subscription, _ = model.NewSubscription()
	s.Subscription.Domain, s.Subscription.Port, s.Subscription.ExternalPort = s.Domain, 18443, 28443
	s.Nodes["reality"].ExternalPort = 24430
	save := func(name string, state *model.State) {
		b, e := model.Encode(state)
		if e != nil {
			t.Fatal(e)
		}
		writeFile(t, name, b)
	}
	save(p.Applied(), s)
	h, err := Handler(s, p)
	if err != nil {
		t.Fatal(err)
	}
	base := "/sub/" + s.Subscription.Token + "/"
	request := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, nil)
		req.Host = s.Domain
		h.ServeHTTP(w, req)
		return w
	}
	files, _ := client.Render(s)
	for _, name := range []string{"sing-box.json", "mihomo.yaml", "links.txt", "base64"} {
		w := request("GET", base+name)
		expected := files[name]
		if name == "base64" {
			expected = []byte(base64.StdEncoding.EncodeToString(files["links.txt"]))
		}
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), expected) {
			t.Fatalf("%s: %d", name, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Profile-Update-Interval") != "6" {
			t.Fatal("wrong subscription headers")
		}
		for _, n := range s.Nodes {
			if n.PrivateKey != "" && strings.Contains(w.Body.String(), n.PrivateKey) {
				t.Fatal("REALITY private key leaked")
			}
		}
		if strings.Contains(w.Body.String(), s.Subscription.Token) {
			t.Fatal("subscription token included in node body")
		}
		if head := request("HEAD", base+name); head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != w.Header().Get("Content-Length") {
			t.Fatal("HEAD differs from GET")
		}
	}
	for _, path := range []string{"/sub", "/sub/", "/sub/" + strings.Repeat("x", 43) + "/sing-box.json", base + "server.json", base + "../state.json", base + "%73ing-box.json", base + "sing-box.json/extra"} {
		if w := request("GET", path); w.Code != 404 {
			t.Fatalf("unexpected exposure: %s: %d", path, w.Code)
		}
	}
	if w := request("POST", base+"sing-box.json"); w.Code != http.StatusMethodNotAllowed {
		t.Fatal(w.Code)
	}
	// Draft edits cannot change what an already running server publishes.
	draft := model.Clone(s)
	draft.Nodes["reality"].Name = "UNAPPLIED-DRAFT"
	save(p.State(), draft)
	if w := request("GET", base+"sing-box.json"); bytes.Contains(w.Body.Bytes(), []byte("UNAPPLIED-DRAFT")) {
		t.Fatal("draft published")
	}
	// No handler restart is needed to see committed node and token rotation.
	s.Nodes["reality"].Name = "COMMITTED-NODE"
	s.Subscription, _ = model.NewSubscription()
	s.Subscription.Port = 18443
	save(p.Applied(), s)
	if w := request("GET", base+"sing-box.json"); w.Code != 404 {
		t.Fatal("old token remained valid")
	}
	base = "/sub/" + s.Subscription.Token + "/"
	if w := request("GET", base+"sing-box.json"); w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("COMMITTED-NODE")) {
		t.Fatal("committed update missing")
	}
	s.Subscription = nil
	save(p.Applied(), s)
	if w := request("GET", base+"sing-box.json"); w.Code != 404 {
		t.Fatal("disabled subscription still served")
	}
}

func TestSubscriptionListenerAndHostScope(t *testing.T) {
	s, p := testState(t)
	s.Subscription, _ = model.NewSubscription()
	sub := s.Subscription
	sub.Port = 18543
	sub.Domain = "sub.example.org"
	sub.IntervalHours = 24
	data, _ := model.Encode(s)
	writeFile(t, p.Applied(), data)
	h, err := Handler(s, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		entry, host, sni string
		want             int
	}{{"dedicated", sub.Domain + ":18543", sub.Domain, 200}, {"dedicated", s.Domain, sub.Domain, 404}, {"dedicated", sub.Domain, s.Domain, 404}, {"ws", sub.Domain, sub.Domain, 404}, {"fallback", sub.Domain, sub.Domain, 404}} {
		req := httptest.NewRequest("GET", "/sub/"+sub.Token+"/sing-box.json", nil)
		req.Host = test.host
		req.TLS = &tls.ConnectionState{ServerName: test.sni}
		w := httptest.NewRecorder()
		subscriptionGate(s, test.entry, h).ServeHTTP(w, req)
		if w.Code != test.want || w.Code == 200 && w.Header().Get("Profile-Update-Interval") != "24" {
			t.Fatal(test, w.Code)
		}
	}
}
