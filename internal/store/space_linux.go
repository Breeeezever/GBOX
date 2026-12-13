package store

import (
	"fmt"
	"golang.org/x/sys/unix"
)

// Only the staging filesystem is relevant here. A separate destination mount
// can still fill up during activation, so all writes must handle ENOSPC.
func checkSpace(dir string, required int64) error {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return err
	}
	if stat.Bsize > 0 && stat.Bavail < (uint64(required)+uint64(stat.Bsize)-1)/uint64(stat.Bsize) {
		return fmt.Errorf("insufficient disk space for transaction snapshot (%d bytes required)", required)
	}
	return nil
}
