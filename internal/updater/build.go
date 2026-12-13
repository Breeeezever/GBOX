// Package updater plans version changes without touching the installed state.
package updater

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"vpskit/internal/core"
	"vpskit/internal/model"
)

const (
	Stable  = "stable"
	Preview = "preview"
	Legacy  = "legacy"
)

// Only the tag release job selects stable. Plain source builds stay preview.
var channel = Preview
var commit = "unknown"
var revision = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})(?:-dirty)?$`)

type Build struct {
	Version string `json:"version"`
	Channel string `json:"channel"`
	Commit  string `json:"commit"`
}

func Current() Build {
	b := Build{model.Version, channel, commit}
	if b.Channel != Stable {
		b.Channel = Preview
	}
	if b.Commit == "unknown" {
		if info, ok := debug.ReadBuildInfo(); ok {
			dirty := false
			for _, s := range info.Settings {
				switch s.Key {
				case "vcs.revision":
					b.Commit = s.Value
				case "vcs.modified":
					dirty = s.Value == "true"
				}
			}
			if dirty {
				b.Commit += "-dirty"
			}
		}
	}
	if !revision.MatchString(b.Commit) {
		b.Commit = "unknown"
	}
	if b.Commit == "unknown" || strings.HasSuffix(b.Commit, "-dirty") {
		b.Channel = Preview
	}
	return b
}

func (b Build) String() string { return fmt.Sprintf("%s [%s %s]", b.Version, b.Channel, b.Commit) }

// Keep the first line readable by pre-0.4 managers and install scripts.
func (b Build) Text() string {
	return fmt.Sprintf("vpskit %s (%s/%s), tested sing-box %s\nchannel=%s commit=%s\n", b.Version, runtime.GOOS, runtime.GOARCH, model.CoreVersion, b.Channel, b.Commit)
}

func parseBuild(data string, arch string) (Build, error) {
	var b Build
	first, extra, _ := strings.Cut(strings.TrimSpace(data), "\n")
	fields := strings.Fields(first)
	if len(fields) < 3 || fields[0] != "vpskit" || !core.ValidVersion(core.GBOX, fields[1]) || fields[2] != "(linux/"+arch+")," {
		return b, errors.New("管理器版本或目标平台不匹配")
	}
	b = Build{fields[1], Legacy, "unknown"}
	if extra == "" {
		return b, nil
	}
	attrs := strings.Fields(extra)
	if len(attrs) != 2 || !strings.HasPrefix(attrs[0], "channel=") || !strings.HasPrefix(attrs[1], "commit=") {
		return Build{}, errors.New("管理器构建信息格式错误")
	}
	b.Channel = strings.TrimPrefix(attrs[0], "channel=")
	b.Commit = strings.TrimPrefix(attrs[1], "commit=")
	if b.Channel != Stable && b.Channel != Preview || !revision.MatchString(b.Commit) && b.Commit != "unknown" || b.Channel == Stable && (b.Commit == "unknown" || strings.HasSuffix(b.Commit, "-dirty")) {
		return Build{}, errors.New("管理器构建身份无效")
	}
	return b, nil
}

func Inspect(ctx context.Context, binary string, run func(context.Context, string, ...string) ([]byte, error)) (Build, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	data, err := run(ctx, binary, "version")
	if err != nil {
		return Build{}, fmt.Errorf("读取管理器版本失败: %w", err)
	}
	return parseBuild(string(data), runtime.GOARCH)
}

func (b Build) CheckRelease(version string) error {
	if b.Version != version || b.Channel != Stable && !(b.Channel == Legacy && core.CompareVersion(version, "0.4.0") < 0) {
		return errors.New("管理器发行包版本或渠道不一致")
	}
	return nil
}
