//go:build !linux

package diagnostics

func disk(string) Capacity { return Capacity{} }
