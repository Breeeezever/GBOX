// Package client renders private client configurations and portable share links.
package client

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"vpskit/internal/model"
)

type object = map[string]any

// Render returns the four client artifacts without writing files or changing s.
// AnyTLS with REALITY is supported only by the native sing-box artifacts.
func Render(s *model.State) (map[string][]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("client: state is nil")
	}
	s = model.Clone(s)
	if err := model.Validate(s); err != nil {
		return nil, fmt.Errorf("client: %w", err)
	}

	outbounds := make([]object, 0, 4)
	proxies := make([]object, 0, 3)
	links := make([]string, 0, 3)
	for _, kind := range []string{"reality", "anytls", "ws", "hy2"} {
		n := s.Nodes[kind]
		if n == nil || !n.Enabled {
			continue
		}
		outbounds = append(outbounds, singBoxOutbound(s, kind, n))
		if kind != "anytls" {
			proxies = append(proxies, mihomoProxy(s, kind, n))
			// A URI cannot portably carry this private CA and verified name policy.
			if kind != "hy2" || s.HY2CA == "" {
				links = append(links, shareLink(s, kind, n))
			}
		}
	}

	tags := make([]string, 0, len(outbounds))
	for _, outbound := range outbounds {
		tags = append(tags, outbound["tag"].(string))
	}
	selectorTag := unusedName("proxy", tags)
	directTag := unusedName("direct", append(append([]string{}, tags...), selectorTag))
	fullOutbounds := make([]object, 0, len(outbounds)+2)
	final := directTag
	if len(tags) > 0 {
		fullOutbounds = append(fullOutbounds, object{"type": "selector", "tag": selectorTag, "outbounds": tags, "default": tags[0]})
		final = selectorTag
	}
	fullOutbounds = append(fullOutbounds, outbounds...)
	fullOutbounds = append(fullOutbounds, object{"type": "direct", "tag": directTag})
	full := object{
		"log":       object{"level": "warn"},
		"inbounds":  []object{{"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": 2080}},
		"outbounds": fullOutbounds,
		"route":     object{"final": final},
	}

	proxyNames := make([]string, 0, len(proxies))
	for _, proxy := range proxies {
		proxyNames = append(proxyNames, proxy["name"].(string))
	}
	groupName := unusedName("PROXY", proxyNames)
	if len(proxyNames) == 0 {
		// An unsupported-only deployment must never silently bypass the proxy.
		proxyNames = append(proxyNames, "REJECT")
	}
	mihomo := object{
		"mixed-port": 2080, "allow-lan": false, "mode": "rule", "log-level": "warning",
		"proxies":      proxies,
		"proxy-groups": []object{{"name": groupName, "type": "select", "proxies": proxyNames}},
		"rules":        []string{"MATCH," + groupName},
	}

	artifacts := make(map[string][]byte, 4)
	// JSON is a YAML 1.2 subset; this also quotes credentials, names and paths
	// safely without introducing another dependency.
	for name, value := range map[string]any{
		"sing-box.json":           full,
		"sing-box-outbounds.json": object{"outbounds": outbounds},
		"mihomo.yaml":             mihomo,
	} {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("client: encode %s: %w", name, err)
		}
		artifacts[name] = append(data, '\n')
	}
	artifacts["links.txt"] = []byte(strings.Join(links, "\n"))
	if len(links) > 0 {
		artifacts["links.txt"] = append(artifacts["links.txt"], '\n')
	}
	if s.HY2CA != "" && s.Nodes["hy2"].Enabled {
		artifacts["client-notes.txt"] = []byte("HY2 uses a private CA pinned in sing-box JSON and Mihomo YAML. Import the full file; HY2 URI is omitted because it cannot portably carry CA trust and hostname verification. Keep insecure/skip-cert-verify disabled. AnyTLS + REALITY requires sing-box JSON.\n")
	}
	return artifacts, nil
}

func singBoxOutbound(s *model.State, kind string, n *model.Node) object {
	types := map[string]string{"reality": "vless", "anytls": "anytls", "ws": "vless", "hy2": "hysteria2"}
	a := object{"type": types[kind], "tag": n.Name, "server": s.Server, "server_port": model.ClientPort(n)}
	if kind == "reality" || kind == "ws" {
		a["uuid"] = n.UUID
	} else {
		a["password"] = n.Password
	}
	switch kind {
	case "reality", "anytls":
		a["tls"] = object{
			"enabled": true, "server_name": model.EffectiveTarget(s, kind).SNI,
			"utls":    utls(s, n),
			"reality": object{"enabled": true, "public_key": n.PublicKey, "short_id": n.ShortID},
		}
		if kind == "reality" {
			a["flow"] = "xtls-rprx-vision"
		}
	case "ws":
		host := wsHost(s, n)
		if n.CDN {
			a["server"] = host
		}
		a["tls"] = object{"enabled": true, "server_name": host, "utls": utls(s, n)}
		a["transport"] = object{"type": "ws", "path": n.Path, "headers": object{"Host": host}}
	case "hy2":
		a["tls"] = object{"enabled": true, "server_name": s.Domain, "alpn": []string{"h3"}}
		if s.HY2CA != "" {
			a["tls"].(object)["certificate"] = strings.Split(strings.TrimSpace(s.HY2CA), "\n")
		}
		if n.Hop != "" {
			ranges, _ := model.HopRanges(n.Hop)
			ports := make([]string, len(ranges))
			for i, r := range ranges {
				ports[i] = fmt.Sprintf("%d:%d", r.Start, r.End)
			}
			delete(a, "server_port")
			a["server_ports"] = ports
			a["hop_interval"] = strconv.Itoa(n.HopSeconds) + "s"
		}
		if n.Obfs != "" && n.Obfs != "none" {
			a["obfs"] = object{"type": n.Obfs, "password": n.ObfsPassword}
		}
	}
	return a
}

func mihomoProxy(s *model.State, kind string, n *model.Node) object {
	a := object{"name": n.Name, "server": s.Server, "port": model.ClientPort(n)}
	switch kind {
	case "reality":
		a["type"], a["uuid"], a["tls"], a["udp"] = "vless", n.UUID, true, true
		a["network"], a["flow"] = "tcp", "xtls-rprx-vision"
		a["servername"] = model.EffectiveTarget(s, kind).SNI
		a["client-fingerprint"] = model.EffectiveFingerprint(s, n)
		a["reality-opts"] = object{"public-key": n.PublicKey, "short-id": n.ShortID}
	case "ws":
		host := wsHost(s, n)
		a["type"], a["uuid"], a["tls"], a["udp"] = "vless", n.UUID, true, true
		a["network"], a["servername"] = "ws", host
		a["client-fingerprint"] = model.EffectiveFingerprint(s, n)
		a["ws-opts"] = object{"path": n.Path, "headers": object{"Host": host}}
		if n.CDN {
			a["server"] = host
		}
	case "hy2":
		a["type"], a["password"], a["sni"] = "hysteria2", n.Password, s.Domain
		if s.HY2CA != "" {
			block, _ := pem.Decode([]byte(s.HY2CA)) // Render validated it.
			hash := sha256.Sum256(block.Bytes)
			a["fingerprint"] = hex.EncodeToString(hash[:])
		}
		if n.Hop != "" {
			a["ports"], a["hop-interval"] = n.Hop, strconv.Itoa(n.HopSeconds)
		}
		if n.Obfs != "" && n.Obfs != "none" {
			a["obfs"], a["obfs-password"] = n.Obfs, n.ObfsPassword
		}
	}
	return a
}

func shareLink(s *model.State, kind string, n *model.Node) string {
	u := &url.URL{Scheme: "vless", Host: net.JoinHostPort(s.Server, strconv.Itoa(model.ClientPort(n))), User: url.User(n.UUID), Fragment: n.Name}
	q := make(url.Values)
	switch kind {
	case "reality":
		q.Set("encryption", "none")
		q.Set("security", "reality")
		q.Set("type", "tcp")
		q.Set("flow", "xtls-rprx-vision")
		q.Set("sni", model.EffectiveTarget(s, kind).SNI)
		q.Set("fp", model.EffectiveFingerprint(s, n))
		q.Set("pbk", n.PublicKey)
		q.Set("sid", n.ShortID)
	case "ws":
		host := wsHost(s, n)
		if n.CDN {
			u.Host = net.JoinHostPort(host, strconv.Itoa(model.ClientPort(n)))
		}
		q.Set("encryption", "none")
		q.Set("security", "tls")
		q.Set("type", "ws")
		q.Set("sni", host)
		q.Set("host", host)
		q.Set("path", n.Path)
		q.Set("fp", model.EffectiveFingerprint(s, n))
	case "hy2":
		u.Scheme, u.User, u.Path = "hysteria2", url.User(n.Password), "/"
		q.Set("sni", s.Domain)
		if n.Hop != "" {
			q.Set("mport", n.Hop)
		}
		if n.Obfs != "" && n.Obfs != "none" {
			q.Set("obfs", n.Obfs)
			q.Set("obfs-password", n.ObfsPassword)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func utls(s *model.State, n *model.Node) object {
	return object{"enabled": true, "fingerprint": model.EffectiveFingerprint(s, n)}
}

func wsHost(s *model.State, n *model.Node) string {
	if n.Host != "" {
		return n.Host
	}
	return s.Domain
}

func unusedName(base string, used []string) string {
	for candidate, suffix := base, 2; ; suffix++ {
		found := false
		for _, name := range used {
			if name == candidate {
				found = true
				break
			}
		}
		if !found {
			return candidate
		}
		candidate = fmt.Sprintf("%s-%d", base, suffix)
	}
}
