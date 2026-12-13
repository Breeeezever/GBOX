package web

import (
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strconv"
	"strings"

	"vpskit/internal/client"
	"vpskit/internal/model"
)

// Requests only observe the committed snapshot, never an unapplied draft,
// arbitrary export paths, server configuration, or a node's REALITY private key.
func serveSubscription(w http.ResponseWriter, r *http.Request, p model.Paths) {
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
	s, err := model.Load(p.Applied())
	if err != nil || s.Subscription == nil || subtle.ConstantTimeCompare([]byte(parts[2]), []byte(s.Subscription.Token)) != 1 {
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
	files, err := client.Render(s)
	if err != nil {
		http.Error(w, "Subscription unavailable", http.StatusServiceUnavailable)
		return
	}
	data := files[name]
	if name == "base64" {
		data = []byte(base64.StdEncoding.EncodeToString(files["links.txt"]))
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	w.Header().Set("Profile-Update-Interval", strconv.Itoa(s.Subscription.RefreshHours()))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}
