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
	IntervalHours int    `json:"interval_hours,omitempty"`
	Token         string `json:"token"`
	Domain        string `json:"domain,omitempty"`
	Port          int    `json:"port,omitempty"`
	ExternalPort  int    `json:"external_port,omitempty"`
}

func (s *Subscription) RefreshHours() int {
	if s != nil && s.IntervalHours != 0 {
		return s.IntervalHours
	}
	return 6
}

// SubscriptionListener returns the sole local HTTPS entry allowed to publish.
func SubscriptionListener(s *State) string {
	if s == nil || s.Subscription == nil {
		return ""
	}
	if s.Subscription.Port > 0 {
		return "dedicated"
	}
	if hasSelf(s) {
		return "fallback"
	}
	if n := s.Nodes["ws"]; n != nil && n.Enabled {
		return "ws"
	}
	return ""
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
	if err != nil || len(raw) != 32 || len(sub.Token) != 43 {
		return fmt.Errorf("subscription.token must encode 32 random bytes as canonical URL-safe base64")
	}
	if sub.IntervalHours < 0 || sub.IntervalHours > 168 {
		return fmt.Errorf("subscription.interval_hours must be 0 (default) or 1..168")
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
