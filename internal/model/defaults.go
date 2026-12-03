package model

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate credentials: %w", err)
	}
	return b, nil
}
func randomToken(n int) (string, error) {
	b, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func randomUUID() (string, error) {
	b, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// New creates a template. Supply Server, Domain and the WS Host before Validate.
// No subprocesses, network access, or IPv6 probing are needed for credentials.
func New() (*State, error) {
	s := &State{Schema: 2, CoreVersion: CoreVersion, RealityMode: "self",
		External: External{Port: 443}, Fingerprint: "chrome",
		FallbackPort: 24443, WSInnerPort: 10080, CertificateMode: "cloudflare",
		Nodes: make(map[string]*Node, 4)}
	defaults := [...]int{443, 9443, 8443, 443}
	for i, k := range kindOrder {
		n := &Node{Enabled: true, Name: "VPS-" + strings.ToUpper(k), Port: defaults[i]}
		var err error
		if k == "reality" || k == "ws" {
			n.UUID, err = randomUUID()
		} else {
			n.Password, err = randomToken(24)
		}
		if err != nil {
			return nil, err
		}
		if k == "reality" || k == "anytls" {
			private, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("generate REALITY key pair: %w", err)
			}
			n.PrivateKey = base64.RawURLEncoding.EncodeToString(private.Bytes())
			n.PublicKey = base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
			b, err := randomBytes(8)
			if err != nil {
				return nil, err
			}
			n.ShortID = hex.EncodeToString(b)
		}
		if k == "ws" {
			b, err := randomBytes(12)
			if err != nil {
				return nil, err
			}
			n.Path = "/" + hex.EncodeToString(b)
		}
		if k == "hy2" {
			n.HopSeconds, n.Obfs = 30, "none"
			n.ObfsPassword, err = randomToken(24)
			if err != nil {
				return nil, err
			}
		}
		s.Nodes[k] = n
	}
	return s, nil
}
