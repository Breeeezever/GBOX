package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"vpskit/internal/diagnostics"
	"vpskit/internal/model"
	"vpskit/internal/store"
	"vpskit/internal/updater"
)

// Opt in only inside an isolated cgroup, with a trusted, preverified test core.
// The limit is checked against the kernel and against the status panel.
func TestLowMemoryCore(t *testing.T) {
	expected := os.Getenv("VPSKIT_TEST_MEMORY_MIB")
	if expected == "" {
		t.Skip("run scripts/test-low-memory.sh to set cgroup memory and swap limits")
	}
	want, err := strconv.ParseUint(expected, 10, 64)
	if err != nil || want != 128 && want != 256 {
		t.Fatal("expected 128 or 256 MiB")
	}
	src := os.Getenv("VPSKIT_SING_BOX")
	if src == "" {
		t.Fatal("missing verified core")
	}
	old := paths
	t.Cleanup(func() { paths = old })
	paths = model.PathsAt(t.TempDir())
	c := diagnostics.System("/").Cgroup
	if c.Version != 2 || c.Memory.Max == nil || *c.Memory.Max != want<<20 || c.Swap.Max == nil || *c.Swap.Max != 0 {
		t.Fatal("memory or swap limit not enforced")
	}
	logPeak := func(phase string) {
		data, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.HasPrefix(line, "VmHWM:") {
				t.Log(phase, line)
				return
			}
		}
		t.Fatal("missing peak RSS")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	equal := func() {
		t.Helper()
		ok, err := updater.SameBinary(src, paths.Core())
		if err != nil || !ok {
			t.Fatal("core mismatch", err)
		}
	}
	check(os.MkdirAll(paths.Lib, 0700))
	check(replaceCore(context.Background(), model.CoreVersion, src))
	equal()
	logPeak("import")
	for _, changed := range []bool{false, true} {
		tx, err := store.Begin(filepath.Join(paths.Data, "transaction"), []string{paths.Lib}, nil, nil)
		check(err)
		original, err := os.Open(paths.Core())
		check(err)
		before, err := original.Stat()
		check(err)
		if changed {
			check(store.Atomic(paths.Core(), []byte("changed"), 0755))
		}
		check(tx.Restore())
		after, err := os.Stat(paths.Core())
		check(err)
		check(original.Close())
		if changed == os.SameFile(before, after) {
			t.Fatal("unexpected replacement", changed)
		}
		equal()
		check(tx.Clean())
		logPeak(map[bool]string{false: "unchanged", true: "restored"}[changed])
	}
	if n := diagnostics.System("/").Cgroup.OOMKills; n == nil || *n != 0 {
		t.Fatal("OOM events or missing counters")
	}
}
