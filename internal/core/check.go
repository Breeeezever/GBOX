package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpskit/internal/model"
)

// Check invokes the candidate directly, never through a shell. Diagnostic output
// is bounded and omitted from errors because core diagnostics can contain secrets.
func Check(ctx context.Context, binary, config string) error {
	if binary == "" || config == "" {
		return fmt.Errorf("core check requires binary and config paths")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "check", "-c", config)
	sink := &boundedOutput{remaining: 16 << 10}
	cmd.Stdout, cmd.Stderr = sink, sink
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("core check: %w", ctx.Err())
		}
		return fmt.Errorf("core check failed: %w", err)
	}
	return nil
}

type boundedOutput struct {
	mu        sync.Mutex
	remaining int
	data      []byte
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	take := min(n, b.remaining)
	b.data = append(b.data, p[:take]...)
	b.remaining -= take
	return n, nil
}

// Probe checks the target's trusted certificate, TLS 1.3 and negotiated h2.
// The caller is responsible for rejecting targets that loop into local inbounds.
func Probe(ctx context.Context, t model.Target) error { return probe(ctx, t, nil) }

// roots is supplied only by package tests; the public API always uses system roots.
func probe(ctx context.Context, t model.Target, roots *x509.CertPool) error {
	if t.Server == "" || t.SNI == "" || t.Port < 1 || t.Port > 65535 || strings.ContainsAny(t.Server+t.SNI, "\x00\r\n") {
		return fmt.Errorf("TLS probe: invalid target")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 10 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Server, strconv.Itoa(t.Port)))
	if err != nil {
		return fmt.Errorf("TLS probe connect: %w", err)
	}
	defer raw.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			return fmt.Errorf("TLS probe deadline: %w", err)
		}
	}
	c := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: t.SNI, NextProtos: []string{"h2"}, RootCAs: roots})
	defer c.Close()
	if err := c.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS probe handshake: %w", err)
	}
	state := c.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h2" || len(state.VerifiedChains) == 0 {
		return fmt.Errorf("TLS probe requires verified TLS 1.3 and h2")
	}
	return nil
}

var _ io.Writer = (*boundedOutput)(nil)
