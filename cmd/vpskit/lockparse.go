package main

import (
	"strconv"
	"strings"
)

func parseFlockOwner(data string, major, minor, inode uint64) int {
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "FLOCK" || f[2] != "ADVISORY" || f[3] != "WRITE" {
			continue
		}
		id := strings.Split(f[5], ":")
		if len(id) != 3 {
			continue
		}
		ma, e1 := strconv.ParseUint(id[0], 16, 64)
		mi, e2 := strconv.ParseUint(id[1], 16, 64)
		ino, e3 := strconv.ParseUint(id[2], 10, 64)
		pid, e4 := strconv.Atoi(f[4])
		if e1 == nil && e2 == nil && e3 == nil && e4 == nil && ma == major && mi == minor && ino == inode && pid > 0 {
			return pid
		}
	}
	return 0
}
