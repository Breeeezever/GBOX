// Package web provides the managed HTTPS camouflage site and WS reverse proxy.
package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpskit/internal/model"
)

// Handler creates an immutable configuration snapshot. Only the exact configured
// WS path reaches the fixed loopback backend; all other requests use the site.
func Handler(s *model.State, p model.Paths) (http.Handler, error) {
	snapshot := model.Clone(s)
	if err := model.Validate(snapshot); err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	return newHandler(snapshot, p), nil
}

type handler struct {
	paths        model.Paths
	subscription bool
	cache        subscriptionCache
	site         http.Handler
	wsPath       string
	proxy        *httputil.ReverseProxy
	transport    *http.Transport
}

func newHandler(s *model.State, p model.Paths) *handler {
	h := &handler{paths: p, site: siteHandler{paths: p}, subscription: s.Subscription != nil}
	if n := s.Nodes["ws"]; n != nil && n.Enabled {
		target := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(s.WSInnerPort))}
		host := n.Host
		h.wsPath = n.Path
		h.transport = &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second, IdleConnTimeout: 60 * time.Second,
			MaxIdleConns: 32, MaxIdleConnsPerHost: 8, DisableCompression: true,
		}
		h.proxy = &httputil.ReverseProxy{
			Transport: h.transport,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.Out.Host = host
				pr.SetXForwarded()
			},
			ErrorLog: log.New(io.Discard, "", 0),
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
				http.Error(w, "Bad gateway", http.StatusBadGateway)
			},
		}
	}
	return h
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.subscription && strings.HasPrefix(r.URL.Path, "/sub/") {
		h.cache.serve(w, r, h.paths)
		return
	}
	if h.proxy != nil && r.URL.Path == h.wsPath && r.URL.EscapedPath() == h.wsPath {
		h.proxy.ServeHTTP(w, r)
		return
	}
	h.site.ServeHTTP(w, r)
}

func (h *handler) serveSite(w http.ResponseWriter, r *http.Request) {
	if h.subscription && strings.HasPrefix(r.URL.Path, "/sub/") {
		h.cache.serve(w, r, h.paths)
		return
	}
	h.site.ServeHTTP(w, r)
}

// Restrict the authenticated route to the selected listener. Other TLS sites
// keep serving their own content and must never serve a dedicated subscription.
func subscriptionGate(s *model.State, entry string, next http.Handler) http.Handler {
	if s.Subscription == nil {
		return next
	}
	allowed := model.SubscriptionListener(s) == entry
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sub/") && !allowed {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Serve runs all required HTTPS endpoints. It returns nil on normal context
// cancellation. No certificate renewal, process execution or system changes occur.
func Serve(ctx context.Context, s *model.State, p model.Paths) error {
	return serve(ctx, s, p, (&net.ListenConfig{}).Listen)
}

// ServeWithListener runs the same HTTPS service as Serve using an injected
// listener factory. It lets offline acceptance tests force loopback bindings
// while inspecting the network/address that production Serve would request.
func ServeWithListener(ctx context.Context, s *model.State, p model.Paths, listen func(context.Context, string, string) (net.Listener, error)) error {
	if listen == nil {
		return fmt.Errorf("web: listener factory is required")
	}
	return serve(ctx, s, p, listen)
}

type listenFunc func(context.Context, string, string) (net.Listener, error)

func serve(ctx context.Context, s *model.State, p model.Paths, listen listenFunc) error {
	snapshot := model.Clone(s)
	if err := model.Validate(snapshot); err != nil {
		return fmt.Errorf("web: %w", err)
	}
	if ctx.Err() != nil || !model.NeedsWeb(snapshot) {
		return nil
	}
	s = snapshot
	certificates, err := newCertificateCache(p, webDomains(s))
	if err != nil {
		return err
	}
	h := newHandler(s, p)
	if h.transport != nil {
		defer h.transport.CloseIdleConnections()
	}
	tracker := &connectionTracker{connections: make(map[*trackedConn]struct{})}
	defer tracker.closeAll()
	type endpoint struct {
		server   *http.Server
		listener net.Listener
	}
	endpoints := make([]endpoint, 0, 2)
	defer func() {
		for _, endpoint := range endpoints {
			_ = endpoint.listener.Close()
		}
	}()
	bind := func(network, address string, endpointHandler http.Handler) error {
		listener, err := listen(ctx, network, address)
		if err != nil {
			return fmt.Errorf("web: listen %s: %w", address, err)
		}
		server := &http.Server{
			Handler: endpointHandler, TLSConfig: certificates.config(),
			ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
			MaxHeaderBytes: 64 << 10, ErrorLog: log.New(io.Discard, "", 0),
		}
		endpoints = append(endpoints, endpoint{server, &trackedListener{Listener: listener, tracker: tracker}})
		return nil
	}
	if hasSelfTarget(s) {
		if err := bind("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.FallbackPort)), subscriptionGate(s, "fallback", http.HandlerFunc(h.serveSite))); err != nil {
			return err
		}
	}
	if n := s.Nodes["ws"]; n != nil && n.Enabled {
		network, host := "tcp4", "0.0.0.0"
		if s.IPv6 {
			network, host = "tcp", "::"
		}
		if err := bind(network, net.JoinHostPort(host, strconv.Itoa(n.Port)), subscriptionGate(s, "ws", h)); err != nil {
			return err
		}
	}
	if s.Subscription != nil && s.Subscription.Port > 0 {
		network, host := "tcp4", "0.0.0.0"
		if s.IPv6 {
			network, host = "tcp", "::"
		}
		if err := bind(network, net.JoinHostPort(host, strconv.Itoa(s.Subscription.Port)), subscriptionGate(s, "dedicated", http.HandlerFunc(h.serveSite))); err != nil {
			return err
		}
	}
	results := make(chan error, len(endpoints))
	for _, endpoint := range endpoints {
		go func(server *http.Server, listener net.Listener) {
			results <- server.ServeTLS(listener, "", "")
		}(endpoint.server, endpoint.listener)
	}
	remaining := len(endpoints)
	var failure error
	select {
	case <-ctx.Done():
	case err := <-results:
		remaining--
		if !errors.Is(err, http.ErrServerClosed) {
			failure = fmt.Errorf("web: HTTPS server: %w", err)
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var shutdowns sync.WaitGroup
	shutdownErrors := make(chan error, len(endpoints))
	for _, endpoint := range endpoints {
		shutdowns.Add(1)
		go func(server *http.Server) {
			defer shutdowns.Done()
			if err := server.Shutdown(shutdownCtx); err != nil {
				_ = server.Close()
				shutdownErrors <- err
			}
		}(endpoint.server)
	}
	shutdowns.Wait()
	// HTTP Shutdown does not own hijacked WS connections. Close the tracked raw
	// sockets too; ReverseProxy then releases the paired backend connections.
	tracker.closeAll()
	for remaining > 0 {
		err := <-results
		remaining--
		if failure == nil && !errors.Is(err, http.ErrServerClosed) {
			failure = fmt.Errorf("web: HTTPS server: %w", err)
		}
	}
	close(shutdownErrors)
	for err := range shutdownErrors {
		if failure == nil {
			failure = fmt.Errorf("web: shutdown: %w", err)
		}
	}
	return failure
}

func hasSelfTarget(s *model.State) bool {
	for _, kind := range []string{"reality", "anytls"} {
		if n := s.Nodes[kind]; n != nil && n.Enabled && model.EffectiveTarget(s, kind).Mode == "self" {
			return true
		}
	}
	return false
}

func webDomains(s *model.State) []string {
	domains := make([]string, 0, 2)
	if hasSelfTarget(s) {
		domains = append(domains, s.Domain)
	}
	if n := s.Nodes["ws"]; n != nil && n.Enabled && (!hasSelfTarget(s) || n.Host != s.Domain) {
		domains = append(domains, n.Host)
	}
	if s.Subscription != nil {
		domain, _ := model.SubscriptionEndpoint(s)
		found := false
		for _, name := range domains {
			if name == domain {
				found = true
			}
		}
		if !found {
			domains = append(domains, domain)
		}
	}
	return domains
}

type connectionTracker struct {
	mu          sync.Mutex
	closing     bool
	connections map[*trackedConn]struct{}
}

type trackedListener struct {
	net.Listener
	tracker *connectionTracker
}
type trackedConn struct {
	net.Conn
	tracker *connectionTracker
}

func (l *trackedListener) Accept() (net.Conn, error) {
	connection, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tracked := &trackedConn{Conn: connection, tracker: l.tracker}
	l.tracker.mu.Lock()
	defer l.tracker.mu.Unlock()
	if l.tracker.closing {
		_ = connection.Close()
		return nil, net.ErrClosed
	}
	l.tracker.connections[tracked] = struct{}{}
	return tracked, nil
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.tracker.mu.Lock()
	delete(c.tracker.connections, c)
	c.tracker.mu.Unlock()
	return err
}

func (t *connectionTracker) closeAll() {
	t.mu.Lock()
	t.closing = true
	connections := make([]*trackedConn, 0, len(t.connections))
	for connection := range t.connections {
		connections = append(connections, connection)
	}
	t.mu.Unlock()
	for _, connection := range connections {
		_ = connection.Close()
	}
}
