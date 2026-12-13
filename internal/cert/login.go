package cert

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpskit/internal/model"
)

// CloudflareZone describes only the zone used for a requested certificate name.
// It never contains a credential or any unrelated DNS records.
type CloudflareZone struct {
	Domain string
	Name   string
	ID     string
}

// CloudflareTokenFile loads a bounded, owner-only regular file, never a symlink.
func CloudflareTokenFile(path string) (string, error) {
	if err := requirePrivate(path); err != nil {
		return "", err
	}
	data, err := readRegular(path, 512)
	if err != nil {
		return "", fmt.Errorf("read Cloudflare token file: %w", err)
	}
	return validateToken(string(data))
}

func LoadCloudflareToken(p model.Paths) (string, error) {
	return CloudflareTokenFile(filepath.Join(p.Etc, "cloudflare-token"))
}

// CredentialStatus inspects file metadata only. It never reads or transmits the token.
func CredentialStatus(p model.Paths) string {
	file := filepath.Join(p.Etc, "cloudflare-token")
	if err := requirePrivate(file); err != nil {
		if os.IsNotExist(err) {
			return "missing"
		}
		return "invalid"
	}
	fi, err := os.Lstat(file)
	if err != nil || fi.Size() == 0 || fi.Size() > 512 {
		return "invalid"
	}
	return "present"
}

// SaveCloudflareToken persists a credential after the caller's online check.
// The command layer serializes it with configuration/renewal transactions.
func SaveCloudflareToken(p model.Paths, token string) error {
	token, err := validateToken(token)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.Etc, 0700); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(p.Etc, "cloudflare-token"), []byte(token+"\n"), 0600)
}

// ForgetCloudflareToken removes the local copy. Cloudflare revocation is an
// explicit operator action; certificates and ACME account keys remain intact.
func ForgetCloudflareToken(p model.Paths) error {
	path := filepath.Join(p.Etc, "cloudflare-token")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := requirePrivate(path); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDirectory(p.Etc)
}

// CheckCloudflare checks exact zone access using GET requests only. It does not
// claim DNS Edit has been exercised: only real DNS01 issuance can prove that.
// It needs no user-profile permission and leaves existing records untouched.
func CheckCloudflare(ctx context.Context, domains []string, o Options) ([]CloudflareZone, error) {
	if len(domains) == 0 || len(domains) > 100 {
		return nil, errors.New("one to 100 certificate domains are required")
	}
	token, err := validateToken(o.Token)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(domains))
	seen := make(map[string]bool)
	for _, name := range domains {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if err := validDNSIdentifier(name); err != nil {
			return nil, err
		}
		if !seen[name] {
			names, seen[name] = append(names, name), true
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cf, err := newCloudflare(o.CloudflareAPI, token, boundedClient(o.HTTPClient))
	if err != nil {
		return nil, err
	}
	var zones []CloudflareZone
	for _, name := range names {
		id, err := cf.zone(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("check Cloudflare zone for %s: %w; require Zone Read and DNS Edit on the target zone", name, err)
		}
		// Discover the actual accessible zone name without listing other zones.
		zoneName := name
		labels := strings.Split(name, ".")
		for i := 1; i < len(labels)-1; i++ {
			parent := strings.Join(labels[i:], ".")
			if cf.zones[parent] == id {
				zoneName = parent
			}
		}
		query := "/zones/" + id + "/dns_records?type=TXT&per_page=1&name=" + url.QueryEscape("_acme-challenge."+name)
		var records []struct{ ID string }
		if err := cf.call(ctx, http.MethodGet, query, nil, &records); err != nil {
			return nil, fmt.Errorf("check Cloudflare DNS access for %s: %w; require DNS Edit on the target zone", name, err)
		}
		zones = append(zones, CloudflareZone{Domain: name, Name: zoneName, ID: id})
	}
	return zones, nil
}
