//go:build !linux

package main

import (
	"context"
	"errors"
)

func lockManager() (func(), error) { return nil, errors.New("Linux required") }
func lockOwnerPID() (int, error)   { return 0, errors.New("Linux required") }
func platformExec(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("Linux required")
}
