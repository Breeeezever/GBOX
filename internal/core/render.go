// Package core renders and checks sing-box configurations and stages verified releases.
package core

import (
	"encoding/json"
	"fmt"

	"vpskit/internal/model"
)

// Render returns a server configuration without modifying the caller's state.
func Render(s *model.State, p model.Paths) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("render core: nil state")
	}
	s = model.Clone(s)
	if err := model.Validate(s); err != nil {
		return nil, fmt.Errorf("render core: %w", err)
	}
	listen := "0.0.0.0"
	if s.IPv6 {
		listen = "::"
	}
	inbounds := make([]map[string]any, 0, len(model.Kinds))
	for _, kind := range model.Kinds {
		n := s.Nodes[kind]
		if n == nil || !n.Enabled {
			continue
		}
		types := map[string]string{"reality": "vless", "anytls": "anytls", "ws": "vless", "hy2": "hysteria2"}
		a := map[string]any{"type": types[kind], "tag": kind, "listen": listen, "listen_port": n.Port}
		user := map[string]any{"name": "owner"}
		switch kind {
		case "reality", "ws":
			user["uuid"] = n.UUID
			if kind == "reality" {
				user["flow"] = "xtls-rprx-vision"
			}
		default:
			user["password"] = n.Password
		}
		a["users"] = []any{user}
		switch kind {
		case "reality", "anytls":
			target := model.EffectiveTarget(s, kind)
			a["tls"] = map[string]any{
				"enabled": true, "server_name": target.SNI,
				"reality": map[string]any{"enabled": true, "handshake": map[string]any{"server": target.Server, "server_port": target.Port}, "private_key": n.PrivateKey, "short_id": []string{n.ShortID}},
			}
		case "ws":
			a["listen"] = "127.0.0.1"
			a["listen_port"] = s.WSInnerPort
			a["transport"] = map[string]any{"type": "ws", "path": n.Path}
		case "hy2":
			a["tls"] = map[string]any{"enabled": true, "server_name": s.Domain, "alpn": []string{"h3"}, "certificate_path": p.Cert(), "key_path": p.Key()}
			a["masquerade"] = map[string]any{"type": "string", "status_code": 200, "content": "Service available", "headers": map[string]string{"Content-Type": "text/plain; charset=utf-8"}}
			if n.Obfs != "" && n.Obfs != "none" {
				a["obfs"] = map[string]any{"type": n.Obfs, "password": n.ObfsPassword}
			}
		}
		inbounds = append(inbounds, a)
	}
	result := map[string]any{
		"log":       map[string]any{"level": "warn", "timestamp": true},
		"dns":       map[string]any{"servers": []any{map[string]any{"type": "local", "tag": "system"}}},
		"inbounds":  inbounds,
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		// Resolve before matching destination addresses. Resolving only inside
		// direct outbound would let a domain pointing at a private IP bypass
		// the reject rule. The route's resolved addresses are reused by direct.
		"route": map[string]any{"default_domain_resolver": "system", "rules": []any{
			map[string]any{"action": "resolve"},
			map[string]any{"ip_is_private": true, "action": "reject"},
		}, "final": "direct"},
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
