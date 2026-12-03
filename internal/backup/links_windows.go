//go:build windows

package backup

import (
	"errors"
	"os"
	"syscall"
)

func rejectHardlinks(f *os.File) error {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return err
	}
	if info.NumberOfLinks != 1 {
		return errors.New("backup input hard links are forbidden")
	}
	return nil
}
