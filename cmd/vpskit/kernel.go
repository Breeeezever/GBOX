package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"vpskit/internal/platform"
)

func kernelCommand(ctx context.Context, args []string) error {
	f := fs("kernel")
	yes := f.Bool("yes", false, "")
	pos, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "status" && pos[0] != "update" || pos[0] == "status" && f.NFlag() != 0 {
		return errors.New("kernel status | kernel update [--yes]")
	}
	if err = requireRoot(); err != nil {
		return err
	}
	if *yes {
		unlock, err := lockManager()
		if err != nil {
			return err
		}
		defer unlock()
		if _, err = os.Lstat(filepath.Join(paths.Data, "transaction")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("请先执行 vpskit recover")
		}
	}
	return platform.New(paths).Kernel(ctx, os.Stdout, pos[0] == "update", *yes)
}
