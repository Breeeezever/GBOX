package cert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"vpskit/internal/model"
)

type cloudflare struct {
	base   string
	token  string
	client *http.Client
	zones  map[string]string
}

type dnsRecord struct{ zone, id, name string }

type cfEnvelope struct {
	Success bool
	Result  json.RawMessage
	Errors  []struct{ Code int }
}

func readToken(p model.Paths, option string) (string, error) {
	token := strings.TrimSpace(option)
	if token == "" {
		path := filepath.Join(p.Etc, "cloudflare-token")
		data, err := readRegular(path, 512)
		if err != nil {
			return "", fmt.Errorf("read Cloudflare token file: %w", err)
		}
		if err := requirePrivate(path); err != nil {
			return "", err
		}
		token = strings.TrimSpace(string(data))
	}
	if len(token) < 20 || len(token) > 256 {
		return "", errors.New("invalid Cloudflare token format")
	}
	for _, c := range token {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return "", errors.New("invalid Cloudflare token format")
		}
	}
	return token, nil
}

func newCloudflare(base, token string, client *http.Client) (*cloudflare, error) {
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("invalid Cloudflare API endpoint")
	}
	if parsed.Scheme != "https" {
		ip := net.ParseIP(parsed.Hostname())
		if parsed.Scheme != "http" || !(parsed.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
			return nil, errors.New("Cloudflare API requires HTTPS (HTTP is allowed only on loopback)")
		}
	}
	copyClient := *client
	// Never forward an API token to an endpoint chosen by an HTTP redirect.
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cloudflare{base: strings.TrimSuffix(base, "/"), token: token, client: &copyClient, zones: make(map[string]string)}, nil
}

func (c *cloudflare) call(ctx context.Context, method, path string, body any, result any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return errors.New("invalid Cloudflare request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Transport and server error text is untrusted and may echo credentials.
		return errors.New("Cloudflare API request failed")
	}
	defer resp.Body.Close()
	if method == http.MethodDelete && resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Cloudflare API HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024+1))
	if err != nil {
		return errors.New("read Cloudflare API response failed")
	}
	if len(data) > 1024*1024 {
		return errors.New("Cloudflare API response is too large")
	}
	var envelope cfEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return errors.New("invalid Cloudflare API response")
	}
	if !envelope.Success {
		if len(envelope.Errors) > 0 {
			return fmt.Errorf("Cloudflare API error code %d", envelope.Errors[0].Code)
		}
		return errors.New("Cloudflare API returned an unsuccessful result")
	}
	if result != nil {
		if err := json.Unmarshal(envelope.Result, result); err != nil {
			return errors.New("invalid Cloudflare API result")
		}
	}
	return nil
}

func (c *cloudflare) zone(ctx context.Context, domain string) (string, error) {
	if id := c.zones[domain]; id != "" {
		return id, nil
	}
	// Match the closest accessible zone; never request a DNS record listing or
	// alter a pre-existing record. Exact name matching prevents suffix confusion.
	labels := strings.Split(domain, ".")
	for i := 0; i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		if id := c.zones[name]; id != "" {
			c.zones[domain] = id
			return id, nil
		}
		var zones []struct{ ID, Name string }
		if err := c.call(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(name), nil, &zones); err != nil {
			return "", err
		}
		for _, zone := range zones {
			if strings.EqualFold(zone.Name, name) && validResourceID(zone.ID) {
				c.zones[name], c.zones[domain] = zone.ID, zone.ID
				return zone.ID, nil
			}
		}
	}
	return "", fmt.Errorf("no accessible Cloudflare zone for %s", domain)
}

func (c *cloudflare) present(ctx context.Context, domain, value string) (dnsRecord, error) {
	zone, err := c.zone(ctx, domain)
	if err != nil {
		return dnsRecord{}, err
	}
	name := "_acme-challenge." + domain
	body := map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 120}
	var created struct{ ID string }
	if err := c.call(ctx, http.MethodPost, "/zones/"+zone+"/dns_records", body, &created); err != nil {
		return dnsRecord{}, fmt.Errorf("create DNS01 TXT record: %w", err)
	}
	if !validResourceID(created.ID) {
		return dnsRecord{}, errors.New("Cloudflare returned an invalid TXT record ID")
	}
	return dnsRecord{zone: zone, id: created.ID, name: name}, nil
}

func (c *cloudflare) remove(ctx context.Context, record dnsRecord) error {
	if !validResourceID(record.zone) || !validResourceID(record.id) {
		return errors.New("invalid DNS01 cleanup record ID")
	}
	return c.call(ctx, http.MethodDelete, "/zones/"+record.zone+"/dns_records/"+record.id, nil, nil)
}

func validResourceID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
