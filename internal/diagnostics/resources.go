// Package diagnostics collects read-only snapshots. Missing metrics never
// imply zero usage, unlimited resources, or a healthy service.
package diagnostics

import (
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
)

type Capacity struct {
	Total     *uint64 `json:"total_bytes"`
	Available *uint64 `json:"available_bytes"`
}
type Limit struct {
	Current *uint64 `json:"current_bytes"`
	Max     *uint64 `json:"max_bytes"`
}
type Cgroup struct {
	Version  int      `json:"version"`
	CPU      *float64 `json:"cpu_cores"`
	Memory   Limit    `json:"memory"`
	Swap     Limit    `json:"swap"`
	OOMKills *uint64  `json:"oom_kills"`
}
type Resources struct {
	CPUs   int      `json:"logical_cpus"`
	Load1  *float64 `json:"load_1m"`
	Memory Capacity `json:"memory"`
	Swap   Capacity `json:"swap"`
	Disk   Capacity `json:"disk"`
	Cgroup Cgroup   `json:"cgroup"`
}

func System(diskPath string) Resources {
	r := resources(os.DirFS("/"))
	r.Disk = disk(diskPath)
	return r
}
func read(fsys fs.FS, name string) string {
	f, err := fsys.Open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(b) > 65536 {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func number(s string) *uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}
func resources(fsys fs.FS) Resources {
	r := Resources{CPUs: runtime.NumCPU()}
	if f := strings.Fields(read(fsys, "proc/loadavg")); len(f) > 0 {
		if v, err := strconv.ParseFloat(f[0], 64); err == nil && v >= 0 && !math.IsInf(v, 0) {
			r.Load1 = &v
		}
	}
	vals := map[string]*uint64{}
	for line := range strings.SplitSeq(read(fsys, "proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "kB" {
			continue
		}
		if v := number(f[1]); v != nil && *v <= math.MaxUint64/1024 {
			*v *= 1024
			vals[f[0]] = v
		}
	}
	r.Memory = Capacity{vals["MemTotal:"], vals["MemAvailable:"]}
	r.Swap = Capacity{vals["SwapTotal:"], vals["SwapFree:"]}
	r.Cgroup = limits(fsys)
	return r
}

func (c *Cgroup) quota(quota, period string) {
	q, p := number(quota), number(period)
	if q == nil || p == nil || *p == 0 || *q == 0 {
		return
	}
	v := float64(*q) / float64(*p)
	if c.CPU == nil || v < *c.CPU {
		c.CPU = &v
	}
}

// Pair a restrictive ancestor's usage with its own limit, not leaf usage.
func (l *Limit) observe(max, current *uint64) bool {
	if max != nil && (l.Max == nil || *max < *l.Max) {
		l.Max, l.Current = max, current
		return true
	}
	if l.Max == nil && l.Current == nil {
		l.Current = current
		return true
	}
	return false
}
func limits(fsys fs.FS) Cgroup {
	var c Cgroup
	const root = "sys/fs/cgroup"
	for line := range strings.SplitSeq(read(fsys, "proc/self/cgroup"), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 || !strings.HasPrefix(fields[2], "/") {
			continue
		}
		rel := strings.TrimPrefix(fields[2], "/")
		if rel != "" && !fs.ValidPath(rel) {
			continue
		}
		if fields[0] == "0" && fields[1] == "" {
			c.Version = 2
			for dir := path.Join(root, rel); ; dir = path.Dir(dir) {
				field := func(k string) string { return read(fsys, dir+"/"+k) }
				if f := strings.Fields(field("cpu.max")); len(f) == 2 {
					c.quota(f[0], f[1])
				}
				if c.Memory.observe(number(field("memory.max")), number(field("memory.current"))) {
					c.OOMKills = nil
					for row := range strings.SplitSeq(field("memory.events"), "\n") {
						if v, ok := strings.CutPrefix(row, "oom_kill "); ok {
							c.OOMKills = number(v)
						}
					}
				}
				c.Swap.observe(number(field("memory.swap.max")), number(field("memory.swap.current")))
				if dir == root {
					break
				}
			}
			continue
		}
		// Legacy hierarchies may mount cpu and cpuacct together.
		for _, controller := range strings.Split(fields[1], ",") {
			if controller != "cpu" && controller != "memory" {
				continue
			}
			if c.Version == 0 {
				c.Version = 1
			}
			mounts := []string{controller}
			if controller == "cpu" {
				mounts = append(mounts, "cpu,cpuacct", "cpuacct,cpu")
			}
			for _, mount := range mounts {
				prefix := path.Join(root, mount)
				for dir := path.Join(prefix, rel); ; dir = path.Dir(dir) {
					if controller == "memory" {
						n := number(read(fsys, dir+"/memory.limit_in_bytes"))
						if n != nil && *n >= 1<<60 {
							n = nil
						}
						c.Memory.observe(n, number(read(fsys, dir+"/memory.usage_in_bytes")))
					} else {
						c.quota(read(fsys, dir+"/cpu.cfs_quota_us"), read(fsys, dir+"/cpu.cfs_period_us"))
					}
					if dir == prefix {
						break
					}
				}
			}
		}
	}
	return c
}
func mib(p *uint64) string {
	if p == nil {
		return "未知"
	}
	return fmt.Sprintf("%.1f MiB", float64(*p)/(1<<20))
}
func decimal(v *float64) string {
	if v == nil {
		return "未知"
	}
	return fmt.Sprintf("%.2f", *v)
}
func (r Resources) WriteText(w io.Writer) {
	fmt.Fprintf(w, "CPU  %d 个逻辑核，1 分钟负载 %s\n", r.CPUs, decimal(r.Load1))
	fmt.Fprintf(w, "系统内存  可用 %s / 总量 %s    Swap  可用 %s / 总量 %s\n", mib(r.Memory.Available), mib(r.Memory.Total), mib(r.Swap.Available), mib(r.Swap.Total))
	fmt.Fprintf(w, "磁盘  可用 %s / 总量 %s\n", mib(r.Disk.Available), mib(r.Disk.Total))
	c := r.Cgroup
	if c.Version == 0 {
		fmt.Fprintln(w, "cgroup  无可用数据")
		return
	}
	fmt.Fprintf(w, "cgroup v%d  CPU 配额 %s 核，内存已用 %s，上限 %s\n", c.Version, decimal(c.CPU), mib(c.Memory.Current), mib(c.Memory.Max))
	if c.Swap.Current != nil || c.Swap.Max != nil {
		fmt.Fprintf(w, "组内 Swap  已用 %s，上限 %s\n", mib(c.Swap.Current), mib(c.Swap.Max))
	}
	if c.OOMKills != nil {
		fmt.Fprintf(w, "组内 OOM 终止次数  %d\n", *c.OOMKills)
	}
}
