# Third-party notices

The manager is an independent MIT implementation. Its distributed executables
include the Go runtime/standard library and these Go modules, which retain their
own BSD licenses. Full license texts accompany this distribution in third-party/:

- Go toolchain/runtime — Go Authors (local verification used go1.27.4;
  release builds use the toolchain selected by go.mod and Actions).
- golang.org/x/crypto v0.59.0 — Go Authors.
- golang.org/x/term v0.48.0 — Go Authors.
- golang.org/x/sys v0.50.0 — Go Authors.

Module versions and checksums are recorded in go.mod and go.sum at the
repository root. Source is available in the GBOX repository.
The sing-box and Mihomo binaries used for local verification are not included.
sing-box is a separate downloaded executable and retains its upstream license.
No source from dun, AgroSB or ArgoX is incorporated into this implementation.
