package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpskit/internal/client"
	"vpskit/internal/model"
)

// One immutable snapshot per handler. Hash the bytes, not timestamps or file
// names: rapid replacements and in-place edits must both invalidate the cache.
type subscriptionCache struct {
	mu      sync.Mutex
	current *subscriptionSnapshot
}
type subscriptionSnapshot struct {
	digest  [32]byte
	state   *model.State
	once    sync.Once
	files   map[string][]byte
	err     error
	expires time.Time
}

func (c *subscriptionCache) load(path string) (*subscriptionSnapshot, error) {
	raw, err := model.ReadState(path)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.current; s != nil && digest == s.digest {
		return s, nil
	}
	state, err := model.Decode(raw)
	if err != nil {
		return nil, err
	}
	c.current = &subscriptionSnapshot{digest: digest, state: state}
	return c.current, nil
}

// Render lazily after validating the request. Serve only bytes from this
// snapshot. Never fall back to an older snapshot if loading or rendering fails.
func (s *subscriptionSnapshot) render() (map[string][]byte, error) {
	s.once.Do(func() {
		s.files, s.err = client.Render(s.state)
		if s.err != nil {
			return
		}
		s.files["base64"] = []byte(base64.StdEncoding.EncodeToString(s.files["links.txt"]))
		if s.state.HY2CA != "" {
			ca, err := model.ParseHY2CA(s.state.HY2CA)
			if err != nil {
				s.err = err
				return
			}
			s.expires = ca.NotAfter
		}
	})
	if !s.expires.IsZero() && !time.Now().Before(s.expires) {
		return nil, errExpiredSubscriptionCA
	}
	return s.files, s.err
}

var errExpiredSubscriptionCA = errors.New("subscription CA expired")

// Requests only observe the committed snapshot, never an unapplied draft,
// arbitrary export paths, server configuration, or a node's REALITY private key.
func (c *subscriptionCache) serve(w http.ResponseWriter, r *http.Request, p model.Paths) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	notFound := func() { http.NotFound(w, r) }
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) != 4 || parts[1] != "sub" || r.URL.EscapedPath() != r.URL.Path {
		notFound()
		return
	}
	// Limit work for unauthenticated requests before reading or validating state.
	if len(parts[2]) != 43 {
		notFound()
		return
	}
	snapshot, err := c.load(p.Applied())
	if err != nil {
		notFound()
		return
	}
	s := snapshot.state
	if s.Subscription == nil || subtle.ConstantTimeCompare([]byte(parts[2]), []byte(s.Subscription.Token)) != 1 {
		notFound()
		return
	}
	domain, _ := model.SubscriptionEndpoint(s)
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !strings.EqualFold(host, domain) || (r.TLS != nil && !strings.EqualFold(r.TLS.ServerName, domain)) {
		notFound()
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := parts[3]
	contentType := "text/plain; charset=utf-8"
	switch name {
	case "sing-box.json":
		contentType = "application/json"
	case "mihomo.yaml":
		contentType = "application/yaml"
	case "base64", "links.txt":
	default:
		notFound()
		return
	}
	files, err := snapshot.render()
	if err != nil {
		http.Error(w, "Subscription unavailable", http.StatusServiceUnavailable)
		return
	}
	data := files[name]
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	w.Header().Set("Profile-Update-Interval", strconv.Itoa(s.Subscription.RefreshHours()))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}
