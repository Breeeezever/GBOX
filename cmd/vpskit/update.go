package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"vpskit/internal/app"
	"vpskit/internal/core"
	"vpskit/internal/model"
)

type updateOptions struct {
	scope, manager, core, file string
	yes                        bool
}

func parseUpdate(args []string) (updateOptions, error) {
	o := updateOptions{scope: "check"}
	f := fs("update")
	f.StringVar(&o.manager, "manager-version", "", "stable GBOX tag without v")
	f.StringVar(&o.core, "core-version", "", "stable sing-box version")
	f.StringVar(&o.file, "core-file", "", "trusted local core, requires explicit version")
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
		o.scope = pos[0]
	}
	switch o.scope {
	case "core", "manager", "all", "check", "local":
	default:
		return o, errors.New("update check|core|manager|all|local")
	}
	if len(pos) > 1 || o.scope == "check" && f.NFlag() != 0 || o.scope == "core" && o.manager != "" || o.scope == "manager" && o.core != "" || o.scope == "local" && o.manager != "" {
		return o, errors.New("更新范围与参数不匹配")
	}
	if (o.manager != "" && !core.ValidVersion(core.GBOX, o.manager)) || (o.core != "" && !core.ValidVersion(core.SingBox, o.core)) || (o.file != "" && o.core == "") {
		return o, errors.New("请指定稳定版本号，--core-file 必须搭配 --core-version")
	}
	return o, nil
}

// Version discovery never takes the management lock or recovers a pending journal.
func (o updateOptions) plan(ctx context.Context, installedManager, installedCore string, latest func(context.Context, string) (string, error)) (string, string, error) {
	managerVersion, coreVersion := installedManager, installedCore
	resolve := func(repo, current, requested string) (string, error) {
		if requested == "" {
			v, err := latest(ctx, repo)
			if err != nil {
				return "", err
			}
			requested = v
			if core.CompareVersion(requested, current) < 0 {
				return current, nil
			}
		}
		if core.CompareVersion(requested, current) < 0 {
			return "", fmt.Errorf("%s 拒绝降级 %s → %s", repo, current, requested)
		}
		return requested, nil
	}
	var err error
	switch o.scope {
	case "check", "manager", "all":
		managerVersion, err = resolve(core.GBOX, installedManager, o.manager)
	case "local":
		managerVersion, err = resolve(core.GBOX, installedManager, model.Version)
	}
	if err != nil {
		return "", "", err
	}
	if o.scope == "check" || o.scope == "core" || o.scope == "all" || o.scope == "local" && o.core != "" {
		coreVersion, err = resolve(core.SingBox, installedCore, o.core)
	}
	return managerVersion, coreVersion, err
}

func binaryManagerVersion(ctx context.Context, binary string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := platformExec(ctx, binary, "version")
	if err != nil {
		return "", fmt.Errorf("读取管理器版本失败: %w", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 3 || fields[0] != "vpskit" || !core.ValidVersion(core.GBOX, fields[1]) || fields[2] != "(linux/"+runtime.GOARCH+")," {
		return "", errors.New("管理器版本或目标平台不匹配")
	}
	return fields[1], nil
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
	current, err := binaryManagerVersion(ctx, paths.Self)
	if err != nil {
		return err
	}
	if o.scope != "local" && o.scope != "check" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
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
	mv, cv, err := o.plan(ctx, current, s.CoreVersion, d.Latest)
	if err != nil {
		return err
	}
	candidate := model.Clone(s)
	candidate.CoreVersion = cv
	if err = model.Validate(candidate); err != nil {
		return err
	}
	fmt.Printf("GBOX %s → %s\nsing-box %s → %s\n", current, mv, s.CoreVersion, cv)
	if o.scope == "check" {
		return nil
	}
	if mv == current && cv == s.CoreVersion && o.scope != "local" && o.file == "" {
		fmt.Println("无需更新。")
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
	if mv != current && o.scope != "local" {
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
		got, err := binaryManagerVersion(ctx, binary)
		if err != nil {
			return err
		}
		if got != mv {
			return errors.New("管理器发行包版本不一致")
		}
		childArgs := []string{"update", "local", "--yes"}
		if cv != s.CoreVersion || o.file != "" {
			childArgs = append(childArgs, "--core-version", cv)
		}
		if o.file != "" {
			childArgs = append(childArgs, "--core-file", o.file)
		}
		cmd := exec.CommandContext(ctx, binary, childArgs...)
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
	v, err := binaryManagerVersion(ctx, paths.Self)
	if err != nil {
		return err
	}
	if v != current || !reflect.DeepEqual(s, again) {
		return errors.New("检查后部署已变化，请重新检查")
	}
	options := app.Options{}
	if cv != s.CoreVersion || o.file != "" {
		options.Prepare = func(c context.Context) error { return replaceCore(c, cv, o.file) }
	}
	return activate(ctx, m, engine, candidate, false, "", "", "", "", options)
}
