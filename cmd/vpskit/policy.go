package main

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// Queries must not replay a transaction. Even when recovery is pending, allow
// operators to inspect service state and logs before explicitly recovering.
func pendingPolicy(dir, cmd string, args []string, w io.Writer) error {
	_, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	const message = "存在待处理事务，请执行 vpskit recover。"
	if cmd == "status" || cmd == "logs" || (cmd == "bbr" && len(args) == 1 && args[0] == "status") {
		fmt.Fprintln(w, message, "以下信息可能反映中间状态。")
		return nil
	}
	return errors.New(message)
}
