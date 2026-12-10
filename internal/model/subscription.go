package model

import (
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
)

// Subscription is an authenticated HTTPS export, separate from public assets.
// Port zero shares the existing self-REALITY or WS HTTPS endpoint.
type Subscription struct {
	Token        string `json:"token"`
	Domain       string `json:"domain,omitempty"`
	Port         int    `json:"port,omitempty"`
	ExternalPort int    `json:"external_port,omitempty"`
}

func NewSubscription() (*Subscription, error) {
	token, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	return &Subscription{Token: token}, nil
}

func SubscriptionEndpoint(s *State) (domain string, port int) {
	if s == nil || s.Subscription == nil {
		return "", 0
	}
	sub := s.Subscription
	domain = sub.Domain
	if sub.Port > 0 {
		if domain == "" {
			domain = s.Domain
		}
		port = sub.Port
		if sub.ExternalPort > 0 {
			port = sub.ExternalPort
		}
		return
	}
	for _, kind := range []string{"reality", "anytls"} {
		if n := s.Nodes[kind]; n != nil && n.Enabled && EffectiveTarget(s, kind).Mode == "self" {
			if domain == "" {
				domain = s.Domain
			}
			return domain, ClientPort(n)
		}
	}
	if n := s.Nodes["ws"]; n != nil && n.Enabled {
		if domain == "" {
			domain = n.Host
		}
		return domain, ClientPort(n)
	}
	return domain, 0
}

func SubscriptionBaseURL(s *State) string {
	domain, port := SubscriptionEndpoint(s)
	if domain == "" || port == 0 {
		return ""
	}
	host := domain
	if port != 443 {
		host = net.JoinHostPort(domain, strconv.Itoa(port))
	}
	return "https://" + host + "/sub/" + s.Subscription.Token + "/"
}

func validateSubscription(s *State) error {
	sub := s.Subscription
	if sub == nil {
		return nil
	}
	if n := s.Nodes["ws"]; n != nil && n.Enabled && len(n.Path) >= 5 && n.Path[:5] == "/sub/" {
		return fmt.Errorf("WS path conflicts with the subscription namespace")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(sub.Token)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("subscription.token must encode 32 random bytes as canonical URL-safe base64")
	}
	if sub.Port < 0 || sub.Port > 65535 || sub.ExternalPort < 0 || sub.ExternalPort > 65535 {
		return fmt.Errorf("subscription ports must be 0..65535")
	}
	if sub.Port == 0 && sub.ExternalPort != 0 {
		return fmt.Errorf("shared subscription inherits its endpoint's external port")
	}
	domain, port := SubscriptionEndpoint(s)
	if port == 0 {
		return fmt.Errorf("subscription requires a self-REALITY/WS endpoint or an explicit listening port")
	}
	name, err := canonicalHost(domain, true)
	if err != nil {
		return fmt.Errorf("subscription.domain: %w", err)
	}
	if sub.Domain != "" {
		sub.Domain = name
	}
	return nil
}
