//go:build linux

package main

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"syscall"
)

func lockManager() (func(), error) {
	f, e := os.OpenFile("/run/vpskit.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		if e == syscall.EWOULDBLOCK || e == syscall.EAGAIN {
			return nil, fmt.Errorf("%w: %v", errManagerBusy, e)
		}
		return nil, fmt.Errorf("另一个管理操作正在执行：%w", e)
	}
	if e = f.Truncate(0); e == nil {
		_, e = f.WriteString(fmt.Sprint(os.Getpid()))
	}
	if e != nil {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
		return nil, e
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}
func platformExec(ctx context.Context, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	return c.CombinedOutput()
}

// Read kernel lock ownership; an old PID stored in a file is not proof that
// this process owns the flock after a crash or concurrent reacquisition.
func lockOwnerPID() (int, error) {
	f, e := os.Open("/run/vpskit.lock")
	if e != nil {
		return 0, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return 0, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cannot inspect manager lock inode")
	}
	data, e := readSource("/proc/locks", 4<<20)
	if e != nil {
		return 0, e
	}
	pid := parseFlockOwner(string(data), uint64(unix.Major(uint64(st.Dev))), uint64(unix.Minor(uint64(st.Dev))), st.Ino)
	if pid <= 0 {
		return 0, fmt.Errorf("kernel manager lock owner unavailable")
	}
	return pid, nil
}
