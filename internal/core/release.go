package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// These are identifiers, never user-supplied repositories or redirect targets.
const (
	apiRoot = "https://api.github.com/repos/"
	SingBox = "SagerNet/sing-box"
	GBOX    = "Breeeezever/GBOX"
)

var managerVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func ValidVersion(repo, v string) bool {
	return len(v) <= 32 && (repo == GBOX && managerVersion.MatchString(v) || repo == SingBox && stableVersion.MatchString(v))
}

// CompareVersion compares validated canonical stable versions without integer overflow.
func CompareVersion(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		if len(x[i]) != len(y[i]) {
			return len(x[i]) - len(y[i])
		}
		if x[i] != y[i] {
			return strings.Compare(x[i], y[i])
		}
	}
	return 0
}

func (d Downloader) Latest(ctx context.Context, repo string) (string, error) {
	if repo != GBOX && repo != SingBox {
		return "", errors.New("unknown release repository")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c := d.client()
	if d.Client == nil {
		defer c.CloseIdleConnections()
	}
	res, err := get(ctx, c, apiRoot+repo+"/releases/latest")
	if err != nil {
		return "", fmt.Errorf("%s: %w", repo, err)
	}
	defer res.Body.Close()
	data, err := readBounded(contextReader{ctx, res.Body}, releaseLimits.metadata)
	if err != nil {
		return "", err
	}
	var r struct {
		Tag     string `json:"tag_name"`
		Draft   bool   `json:"draft"`
		Preview bool   `json:"prerelease"`
	}
	if json.Unmarshal(data, &r) != nil || r.Draft || r.Preview || !strings.HasPrefix(r.Tag, "v") || !ValidVersion(repo, r.Tag[1:]) {
		return "", fmt.Errorf("%s does not report a supported stable tag", repo)
	}
	return r.Tag[1:], nil
}

func (d Downloader) DownloadManager(ctx context.Context, version, destination string) error {
	limits := releaseLimits
	limits.entries = 4096
	limits.binary = 128 << 20
	return d.stage(ctx, GBOX, version, destination, runtime.GOARCH, limits)
}
