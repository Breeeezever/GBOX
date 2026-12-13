#!/bin/sh
# Local distribution entry point. Installation is owned by the Go transaction.
set -eu
umask 077

fail() { printf 'vpskit installer: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage:
  sh ./install.sh                         # interactive configure
  sh ./install.sh configure
  sh ./install.sh install --config FILE [--token-file FILE] [--core-file FILE]
                         [--chain-file FILE --key-file FILE]
  sh ./install.sh update local [--core-version VERSION --core-file FILE] [--yes]
  sh ./install.sh restore FILE --server ADDRESS [--token-file FILE]

Run from a trusted, extracted local distribution on a Linux VPS as root.
No manager or core is downloaded by this shell script. The Go install/configure
command may download sing-box and contact ACME/Cloudflare as configured.
USAGE
}

if [ "$#" -eq 0 ]; then set -- configure; fi
case "$1" in
    --help|-h|help) usage; exit 0 ;;
    configure)
        [ "$#" -eq 1 ] || fail 'configure takes no arguments'
        ;;
    install|restore) ;;
    update) [ "${2:-}" = local ] || fail 'only update local is supported by this entry point' ;;
    *) usage >&2; fail 'only configure, install, update local or restore is supported' ;;
esac

for utility in uname id dirname sha256sum awk chmod; do
    command -v "$utility" >/dev/null 2>&1 || fail "missing required utility: $utility"
done
[ "$(uname -s)" = Linux ] || fail 'Linux is required'
[ "$(id -u)" = 0 ] || fail 'run as root on the target VPS'
[ -f /etc/debian_version ] || [ -f /etc/alpine-release ] ||
    fail 'only Debian, Ubuntu and Alpine are supported'
if [ -d /run/systemd/system ]; then
    command -v systemctl >/dev/null 2>&1 || fail 'systemctl is required'
elif [ -d /run/openrc ]; then
    for utility in rc-service rc-update supervise-daemon crond; do
        command -v "$utility" >/dev/null 2>&1 || fail "OpenRC prerequisite missing: $utility"
    done
else
    fail 'a running systemd or OpenRC environment is required; ordinary containers are unsupported'
fi

case "$(uname -m)" in
    x86_64|amd64) binary=vpskit-linux-amd64 ;;
    aarch64|arm64) binary=vpskit-linux-arm64 ;;
    *) fail 'only Linux amd64 and arm64 distributions are provided' ;;
esac
bundle_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P) || fail 'cannot locate distribution'
manifest=$bundle_dir/SHA256SUMS
[ -f "$manifest" ] && [ ! -L "$manifest" ] || fail 'missing or symlinked SHA256SUMS'
[ -f "$bundle_dir/$binary" ] && [ ! -L "$bundle_dir/$binary" ] || fail "missing or symlinked $binary"
expected=$(awk -v wanted="$binary" '
    $2 == wanted || $2 == "*" wanted { count++; hash=$1; if (NF != 2) malformed=1 }
    END {
        if (malformed || count != 1 || length(hash) != 64 || hash ~ /[^0-9a-fA-F]/) exit 1
        print hash
    }
' "$manifest") || fail 'SHA256SUMS must contain one valid entry for the selected binary'
(cd "$bundle_dir" && printf '%s  %s\n' "$expected" "$binary" | sha256sum -c -) ||
    fail 'binary checksum verification failed'

# Only the extracted candidate gains execute permission here. Never cp/install/mv
# anything into /usr/local/bin: configure/install snapshots and replaces it inside
# the application's transaction, including recovery and rollback.
chmod u+x "$bundle_dir/$binary" || fail 'cannot make local candidate executable'
exec "$bundle_dir/$binary" "$@"
