package diagnostics

import "golang.org/x/sys/unix"

func disk(dir string) Capacity {
	var st unix.Statfs_t
	if unix.Statfs(dir, &st) != nil || st.Bsize <= 0 {
		return Capacity{}
	}
	total, free := st.Blocks*uint64(st.Bsize), st.Bavail*uint64(st.Bsize)
	return Capacity{&total, &free}
}
