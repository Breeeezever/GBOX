package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"

	"vpskit/internal/app"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/updater"
)

type updateOptions struct {
	updater.Request
	yes bool
}

func parseUpdate(args []string) (updateOptions, error) {
	o := updateOptions{Request: updater.Request{Scope: "check"}}
	f := fs("update")
	f.StringVar(&o.ManagerVersion, "manager-version", "", "stable GBOX tag without v")
	f.StringVar(&o.CoreVersion, "core-version", "", "stable sing-box version")
	f.StringVar(&o.CoreFile, "core-file", "", "trusted local core, requires explicit version")
	f.BoolVar(&o.Reinstall, "reinstall", false, "reinstall manager even when current")
	f.BoolVar(&o.yes, "yes", false, "activate changes")
	pos, err := parse(f, args)
	if err != nil {
		return o, err
	}
	empty := false
	f.Visit(func(v *flag.Flag) {
		if v.Value.String() == "" {
			empty = true
		}
	})
	if empty {
		return o, errors.New("更新参数不可为空")
	}
	if len(pos) == 1 {
		o.Scope = pos[0]
	}
	if len(pos) > 1 || o.Scope == "check" && f.NFlag() != 0 {
		return o, errors.New("更新范围与参数不匹配")
	}
	return o, o.Validate()
}

// Tie the pre-download confirmation to the installed build and configuration.
// Only the digest, never the serialized state, crosses the process boundary.
const updateGuard = "VPSKIT_EXPECTED_DEPLOYMENT"

func deploymentID(build updater.Build, s *model.State) (string, error) {
	data, err := model.Encode(s)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintln(h, build.String())
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func updateCommand(ctx context.Context, args []string) error {
	o, err := parseUpdate(args)
	if err != nil {
		return err
	}
	return runUpdate(ctx, o, nil)
}
func runUpdate(ctx context.Context, o updateOptions, confirm func() bool) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(paths.Data, "transaction")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("请先执行 vpskit recover")
	}
	s, err := nodeBase()
	if err != nil {
		return err
	}
	current, err := updater.Inspect(ctx, paths.Self, platformExec)
	if err != nil {
		return err
	}
	id, err := deploymentID(current, s)
	if err != nil {
		return err
	}
	if o.Scope == "local" {
		if want := os.Getenv(updateGuard); want != "" && want != id {
			return errors.New("下载期间部署已变化，请重新检查")
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if o.Scope != "local" && o.Scope != "check" {
		a, err := os.Stat(exe)
		if err != nil {
			return err
		}
		b, err := os.Stat(paths.Self)
		if err != nil {
			return err
		}
		if !os.SameFile(a, b) {
			return errors.New("请使用已安装的 vpskit，或从可信发行包执行 update local")
		}
	}
	d := core.Downloader{}
	plan, err := o.Resolve(ctx, current, s.CoreVersion, updater.Current(), d.Latest)
	if err != nil {
		return err
	}
	if o.Scope == "local" && !plan.ReplaceManager {
		same, err := updater.SameBinary(exe, paths.Self)
		if err != nil {
			return err
		}
		plan.ReplaceManager = !same
	}
	mv, cv := plan.Manager.Version, plan.Core
	candidate := model.Clone(s)
	candidate.CoreVersion = cv
	if err = model.Validate(candidate); err != nil {
		return err
	}
	fmt.Printf("GBOX %s → %s\nsing-box %s → %s\n", current, plan.Manager, s.CoreVersion, cv)
	if !plan.ReplaceManager && !plan.ReplaceCore {
		fmt.Println("无需更新。")
		return nil
	}
	if plan.ReplaceManager && mv == current.Version {
		fmt.Println("将替换同版本管理器并刷新服务定义。")
	}
	if plan.ReplaceCore && cv == s.CoreVersion {
		fmt.Println("将使用指定的本地核心文件。")
	}
	if o.Scope == "check" {
		return nil
	}
	if confirm != nil {
		if !confirm() {
			return nil
		}
		o.yes = true
	}
	if !o.yes {
		fmt.Println("仅预览。显式追加 --yes 才会安装并重启服务。")
		return nil
	}
	if plan.ReplaceManager && o.Scope != "local" {
		// Start the verified new executable before locking. It owns generation of
		// the candidate state and unit files, and runs exactly one Apply transaction.
		dir, err := os.MkdirTemp(filepath.Dir(paths.Lib), ".gbox-update-*")
		if err != nil {
			return err
		}
		defer os.Remove(dir)
		binary := filepath.Join(dir, "vpskit")
		defer os.Remove(binary)
		if err = d.DownloadManager(ctx, mv, binary); err != nil {
			return err
		}
		got, err := updater.Inspect(ctx, binary, platformExec)
		if err != nil {
			return err
		}
		if err = got.CheckRelease(mv); err != nil {
			return err
		}
		childArgs := []string{"update", "local", "--yes"}
		if o.Reinstall {
			childArgs = append(childArgs, "--reinstall")
		}
		if plan.ReplaceCore {
			childArgs = append(childArgs, "--core-version", cv)
		}
		if o.CoreFile != "" {
			childArgs = append(childArgs, "--core-file", o.CoreFile)
		}
		cmd := exec.CommandContext(ctx, binary, childArgs...)
		cmd.Env = append(os.Environ(), updateGuard+"="+id)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		// Let the child cancel and roll back its own journal on interruption.
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		return cmd.Run()
	}
	m, engine, err := manager()
	if err != nil {
		return err
	}
	unlock, err := lockManager()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err = os.Lstat(engine.JournalDir()); !errors.Is(err, os.ErrNotExist) {
		return errors.New("更新前请执行 vpskit recover")
	}
	again, err := nodeBase()
	if err != nil {
		return err
	}
	v, err := updater.Inspect(ctx, paths.Self, platformExec)
	if err != nil {
		return err
	}
	if v != current || !reflect.DeepEqual(s, again) {
		return errors.New("检查后部署已变化，请重新检查")
	}
	options := app.Options{}
	if plan.ReplaceCore {
		options.Prepare = func(c context.Context) error { return replaceCore(c, cv, o.CoreFile) }
	}
	return activate(ctx, m, engine, candidate, false, "", "", "", "", options)
}
