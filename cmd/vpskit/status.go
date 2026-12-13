package main

import (
	"context"
	"errors"
	"os"
	"runtime"

	"vpskit/internal/diagnostics"
	"vpskit/internal/platform"
)

// This path takes no write lock and performs no recovery or external API calls.
func statusCommand(ctx context.Context, args []string) error {
	f := fs("status")
	machine := f.Bool("json", false, "JSON output")
	only := f.Bool("resources", false, "system resources only")
	if err := parseOnlyFlags(f, args); err != nil {
		return err
	}
	if *only {
		if runtime.GOOS != "linux" {
			return errors.New("资源查询仅支持 Linux")
		}
		r := diagnostics.System("/")
		if *machine {
			return printView(r)
		}
		r.WriteText(os.Stdout)
		return nil
	}
	if err := requireRoot(); err != nil {
		return err
	}
	report, err := diagnostics.Collect(ctx, platform.New(paths))
	if *machine {
		return errors.Join(err, printView(report))
	}
	report.WriteText(os.Stdout)
	return err
}
