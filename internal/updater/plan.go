package updater

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"

	"vpskit/internal/core"
)

type Request struct {
	Scope, ManagerVersion, CoreVersion, CoreFile string
	Reinstall                                    bool
}

type Plan struct {
	Manager                     Build
	Core                        string
	ReplaceManager, ReplaceCore bool
}

func (r Request) Validate() error {
	switch r.Scope {
	case "check":
		if r.ManagerVersion != "" || r.CoreVersion != "" || r.Reinstall {
			return errors.New("check 不接受修改参数")
		}
	case "manager":
		if r.CoreVersion != "" {
			return errors.New("manager 不接受核心参数")
		}
	case "core":
		if r.ManagerVersion != "" || r.Reinstall {
			return errors.New("core 不接受管理器参数")
		}
	case "local":
		if r.ManagerVersion != "" {
			return errors.New("local 使用当前发行包的版本")
		}
	case "all":
	default:
		return errors.New("update check|core|manager|all|local")
	}
	if r.ManagerVersion != "" && !core.ValidVersion(core.GBOX, r.ManagerVersion) || r.CoreVersion != "" && !core.ValidVersion(core.SingBox, r.CoreVersion) || r.CoreFile != "" && r.CoreVersion == "" {
		return errors.New("请指定稳定版本号，--core-file 必须搭配 --core-version")
	}
	return nil
}

type Latest func(context.Context, string) (string, error)

// A lower automatically discovered release is never a downgrade target. In
// particular it must not promote a newer, as yet unpublished preview to stable.
func resolve(ctx context.Context, repo, current, want string, latest Latest) (string, error) {
	auto := want == ""
	if auto {
		v, err := latest(ctx, repo)
		if err != nil {
			return "", err
		}
		want = v
	}
	if !core.ValidVersion(repo, want) {
		return "", errors.New("版本号无效")
	}
	if core.CompareVersion(want, current) < 0 && !auto {
		return "", fmt.Errorf("%s 拒绝降级 %s → %s", repo, current, want)
	}
	return want, nil
}

// Resolve is read-only. Online candidates always come from stable releases.
// Local packages may have an unknown revision. Compare their bytes if needed.
func (r Request) Resolve(ctx context.Context, current Build, installedCore string, local Build, latest Latest) (Plan, error) {
	p := Plan{Manager: current, Core: installedCore}
	if err := r.Validate(); err != nil {
		return p, err
	}
	if !core.ValidVersion(core.GBOX, current.Version) || !core.ValidVersion(core.SingBox, installedCore) {
		return p, errors.New("已安装版本号无效")
	}
	switch r.Scope {
	case "local":
		if !core.ValidVersion(core.GBOX, local.Version) || core.CompareVersion(local.Version, current.Version) < 0 {
			return p, errors.New("拒绝降级管理器或安装无效本地版本")
		}
		p.Manager = local
		p.ReplaceManager = local != current || r.Reinstall
	case "manager", "all", "check":
		requested := r.ManagerVersion
		if r.Reinstall && requested == "" {
			requested = current.Version
		}
		v, err := resolve(ctx, core.GBOX, current.Version, requested, latest)
		if err != nil {
			return p, err
		}
		cmp := core.CompareVersion(v, current.Version)
		if cmp > 0 || cmp == 0 && (current.Channel != Stable || r.Reinstall) {
			p.Manager = Build{v, Stable, "pending"}
			p.ReplaceManager = true
		}
	}
	if r.Scope == "core" || r.Scope == "all" || r.Scope == "check" || r.Scope == "local" && r.CoreVersion != "" {
		v, err := resolve(ctx, core.SingBox, installedCore, r.CoreVersion, latest)
		if err != nil {
			return p, err
		}
		if core.CompareVersion(v, installedCore) > 0 {
			p.Core = v
		}
		p.ReplaceCore = p.Core != installedCore || r.CoreFile != ""
	}
	return p, nil
}

// SameBinary compares two trusted local manager files in bounded memory.
func SameBinary(a, b string) (bool, error) {
	left, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	right, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	const max = 128 << 20
	if !left.Mode().IsRegular() || !right.Mode().IsRegular() || left.Size() > max || right.Size() > max {
		return false, errors.New("管理器文件类型或大小无效")
	}
	if os.SameFile(left, right) {
		return true, nil
	}
	if left.Size() != right.Size() {
		return false, nil
	}
	digest := func(name string) (string, error) {
		f, err := os.Open(name)
		if err != nil {
			return "", err
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, max+1))
		if err != nil {
			return "", err
		}
		if n != left.Size() {
			return "", errors.New("读取时管理器文件大小已变化")
		}
		return string(h.Sum(nil)), nil
	}
	x, err := digest(a)
	if err != nil {
		return false, err
	}
	y, err := digest(b)
	return x == y, err
}
