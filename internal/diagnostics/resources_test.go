package diagnostics

import (
	"bytes"
	"testing"
	"testing/fstest"
)

func fixture(files map[string]string) fstest.MapFS {
	f := fstest.MapFS{}
	for k, s := range files {
		f[k] = &fstest.MapFile{Data: []byte(s)}
	}
	return f
}
func TestNestedLimits(t *testing.T) {
	f := fixture(map[string]string{
		"proc/meminfo":                       "MemTotal: 4096000 kB\nMemAvailable: 2048000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB",
		"proc/loadavg":                       "0.25 0.02 0.01 1/88 47",
		"proc/self/cgroup":                   "0::/guest/sub",
		"sys/fs/cgroup/guest/sub/memory.max": "max", "sys/fs/cgroup/guest/sub/memory.current": "1000",
		"sys/fs/cgroup/guest/memory.max": "256000000", "sys/fs/cgroup/guest/memory.current": "93000000", "sys/fs/cgroup/guest/memory.events": "oom 3\noom_kill 2",
		"sys/fs/cgroup/guest/sub/cpu.max": "200000 100000", "sys/fs/cgroup/guest/cpu.max": "50000 100000",
		"sys/fs/cgroup/guest/sub/memory.swap.max": "0", "sys/fs/cgroup/guest/sub/memory.swap.current": "0",
		"sys/fs/cgroup/memory.max": "999999999", "sys/fs/cgroup/memory.current": "888888888",
	})
	r := resources(f)
	c := r.Cgroup
	if *r.Memory.Total != 4096000*1024 || *r.Memory.Available != 2048000*1024 || *r.Swap.Total != 0 || *r.Load1 != 0.25 {
		t.Fatal(r)
	}
	if c.Version != 2 || *c.Memory.Max != 256000000 || *c.Memory.Current != 93000000 || *c.CPU != 0.5 || *c.Swap.Max != 0 || *c.OOMKills != 2 {
		t.Fatal(c)
	}
	var b bytes.Buffer
	r.WriteText(&b)
	if !bytes.Contains(b.Bytes(), []byte("244.1 MiB")) {
		t.Fatal(b.String())
	}
}
func TestLegacyLimits(t *testing.T) {
	c := limits(fixture(map[string]string{"proc/self/cgroup": "4:memory:/vps\n2:cpu,cpuacct:/vps", "sys/fs/cgroup/memory/vps/memory.limit_in_bytes": "134217728", "sys/fs/cgroup/memory/vps/memory.usage_in_bytes": "12345678", "sys/fs/cgroup/cpu,cpuacct/vps/cpu.cfs_period_us": "100000", "sys/fs/cgroup/cpu,cpuacct/vps/cpu.cfs_quota_us": "125000"}))
	if c.Version != 1 || *c.Memory.Max != 128<<20 || *c.Memory.Current != 12345678 || *c.CPU != 1.25 || c.Swap.Max != nil {
		t.Fatal(c)
	}
}
func TestUnavailableMetrics(t *testing.T) {
	for _, cg := range []string{"", "0::/../../elsewhere", "0::/", "2:memory:/"} {
		r := resources(fixture(map[string]string{"proc/self/cgroup": cg, "proc/loadavg": "NaN", "proc/meminfo": "MemTotal: 18446744073709551615 kB", "sys/fs/cgroup/memory.max": "max", "sys/fs/cgroup/cpu.max": "5 0", "sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712"}))
		if r.Memory.Total != nil || r.Load1 != nil || r.Cgroup.CPU != nil || r.Cgroup.Memory.Max != nil {
			t.Fatal(r)
		}
	}
}
