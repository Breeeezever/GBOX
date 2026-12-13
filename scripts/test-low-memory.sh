#!/bin/sh
# Run from the checkout on a Linux cgroup v2 host with an active user manager.
set -eu
: "${VPSKIT_SING_BOX:?set an absolute path to a verified sing-box test binary}"
case "$VPSKIT_SING_BOX" in /*) ;; *) echo 'absolute core path required' >&2; exit 1;; esac
[ -x "$VPSKIT_SING_BOX" ] || exit 1
work=$(mktemp -d)
trap 'rm -f "$work/cli.test"; rmdir "$work"' EXIT
if [ -n "${VPSKIT_CLI_TEST:-}" ]; then
    cp "$VPSKIT_CLI_TEST" "$work/cli.test"
else
    go test -mod=readonly -c -o "$work/cli.test" ./cmd/vpskit
fi
chmod 700 "$work/cli.test"
for mem in 128 256; do
    echo "Testing ${mem} MiB with swap disabled"
    systemd-run --user --quiet --collect --wait --pipe \
        -p "MemoryMax=${mem}M" -p MemorySwapMax=0 \
        --setenv="VPSKIT_TEST_MEMORY_MIB=$mem" --setenv="VPSKIT_SING_BOX=$VPSKIT_SING_BOX" \
        "$work/cli.test" -test.run '^TestLowMemoryCore$' -test.v -test.timeout 3m
done
