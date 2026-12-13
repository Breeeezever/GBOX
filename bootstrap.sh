#!/bin/sh
# Standalone public-release bootstrap; no local SDK or source checkout is used.
set -eu
umask 077
LC_ALL=C
export LC_ALL
# User defaults must not override TLS policy or tar's inventory/extraction rules.
unset TAR_OPTIONS GZIP

fail() { printf 'GBOX bootstrap: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage:
  sh bootstrap.sh [configure]
  sh bootstrap.sh install --config FILE [--token-file FILE] [--core-file FILE]
                          [--chain-file FILE --key-file FILE]
  sh bootstrap.sh update local [--core-version VERSION --core-file FILE] [--yes]
  sh bootstrap.sh restore FILE --server ADDRESS [--token-file FILE]
  sh bootstrap.sh --help

Requires Linux, root, amd64/arm64, curl, GNU tar, awk, sha256sum and mktemp.
Alpine: install GNU tar beforehand with apk add tar (BusyBox tar is unsupported).
Bootstrap never installs dependencies.
GBOX_REPOSITORY defaults to Breeeezever/GBOX (an owner/repo override is allowed).
GBOX_VERSION pins a stable version, e.g. 0.2.1 or v0.2.1; unset/empty uses the
latest stable release. Its tag must be vMAJOR.MINOR.PATCH.

Downloads GBOX-VERSION-linux-amd64-arm64.tar.gz and the release's SHA256SUMS
over HTTPS. A published release with these assets is required; there is no
source/main fallback. Checksums detect corruption, not independent authenticity.
Use private files for secrets (for example --token-file); do not put secrets
in command-line arguments. Arguments and the working directory are preserved.
USAGE
}

# Help is available before platform, privilege, environment or network checks.
if [ "$#" -eq 0 ]; then set -- configure; fi
case "$1" in
    --help|-h|help) usage; exit 0 ;;
    configure) [ "$#" -eq 1 ] || fail 'configure takes no arguments' ;;
    install|restore) ;;
    update) [ "${2:-}" = local ] || fail 'only update local is supported by this entry point' ;;
    *) fail 'expected configure, install, update local or restore; use --help' ;;
esac

for utility in uname id; do
    command -v "$utility" >/dev/null 2>&1 || fail "missing required utility: $utility"
done
[ "$(uname -s)" = Linux ] || fail 'Linux is required'
[ "$(id -u)" = 0 ] || fail 'run as root on the target Linux VPS'
case "$(uname -m)" in
    x86_64|amd64|aarch64|arm64) ;;
    *) fail 'only Linux amd64 and arm64 are supported' ;;
esac
for utility in curl tar awk sha256sum mktemp mkdir chmod rm cat; do
    command -v "$utility" >/dev/null 2>&1 ||
        fail "missing required utility: $utility (bootstrap does not install dependencies)"
done
tar_version=$(tar --version 2>/dev/null) ||
    fail 'GNU tar is required; on Alpine run: apk add tar (no dependencies are installed automatically)'
case "$tar_version" in
    *'GNU tar'*) ;;
    *) fail 'GNU tar is required; on Alpine run: apk add tar (BusyBox tar is unsupported)' ;;
esac

repository=${GBOX_REPOSITORY-Breeeezever/GBOX}
case "$repository" in
    ''|*[!A-Za-z0-9._/-]*) fail 'GBOX_REPOSITORY must be a valid owner/repo' ;;
esac
awk -v repo="$repository" 'BEGIN {
    n=split(repo, a, "/")
    if (n != 2 || length(a[1]) > 39 ||
        a[1] !~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/ ||
        length(a[2]) > 100 || a[2] !~ /^[A-Za-z0-9._-]+$/ ||
        a[2] == "." || a[2] == "..") exit 1
}' || fail 'GBOX_REPOSITORY must be a valid owner/repo'

validate_version() {
    case "$1" in ''|*[!0-9.]*) return 1 ;; esac
    awk -v version="$1" 'BEGIN {
        if (split(version, a, ".") != 3) exit 1
        for (i=1; i<=3; i++) if (a[i] !~ /^(0|[1-9][0-9]*)$/) exit 1
    }'
}
version=${GBOX_VERSION-}
version=${version#v}
if [ -n "${GBOX_VERSION-}" ]; then
    validate_version "$version" || fail 'GBOX_VERSION must be a stable MAJOR.MINOR.PATCH (optional v prefix)'
fi

stage=
installer_pid=
cleanup() {
    if [ -n "$stage" ]; then rm -rf -- "$stage"; fi
}
interrupted() {
    trap '' HUP INT TERM
    if [ -n "$installer_pid" ]; then
        kill -TERM "$installer_pid" 2>/dev/null || :
        wait "$installer_pid" 2>/dev/null || :
    fi
    exit "$1"
}
trap cleanup 0
trap 'interrupted 129' HUP
trap 'interrupted 130' INT
trap 'interrupted 143' TERM
# A fixed absolute template avoids unsafe TMPDIR values and relative paths.
stage=$(mktemp -d /tmp/gbox-bootstrap.XXXXXXXXXX) || fail 'cannot create private temporary directory'
case "$stage" in
    /tmp/gbox-bootstrap.*) ;;
    *) stage=; fail 'mktemp returned an unexpected temporary path' ;;
esac
chmod 700 "$stage" || fail 'cannot secure temporary directory'

release_base=https://github.com/$repository/releases
if [ -z "$version" ]; then
    # Resolve the redirect target, never scrape HTML or grep GitHub API JSON.
    latest_url=$(curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --fail --silent --show-error --location --head --max-redirs 10 \
        --connect-timeout 15 --max-time 60 --output /dev/null \
        --write-out '%{url_effective}' "$release_base/latest") ||
        fail "cannot resolve latest stable release for $repository; it may not be published yet (or the network is unavailable)"
    case "$latest_url" in
        "$release_base/tag/v"*) version=${latest_url#"$release_base/tag/v"} ;;
        *) fail 'latest release did not resolve to the expected repository and vMAJOR.MINOR.PATCH tag; set GBOX_VERSION explicitly' ;;
    esac
    validate_version "$version" || fail 'latest release is not a stable vMAJOR.MINOR.PATCH tag; set GBOX_VERSION explicitly'
fi

asset=GBOX-$version-linux-amd64-arm64.tar.gz
bundle=GBOX-$version
download_base=$release_base/download/v$version
download() {
    curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --fail --silent --show-error --location --max-redirs 10 \
        --connect-timeout 15 --max-time 600 --output "$2" "$1"
}
printf 'GBOX bootstrap: downloading %s from %s\n' "$asset" "$repository" >&2
download "$download_base/SHA256SUMS" "$stage/SHA256SUMS" ||
    fail "cannot download release SHA256SUMS for v$version; publish the release and required assets first, or check network access"
download "$download_base/$asset" "$stage/$asset" ||
    fail "cannot download $asset; the release asset must exist (no source fallback is used)"

# Accept sha256sum text/binary records, but exactly one record for this filename.
# Reject duplicate, malformed, escaped and substring-only matches.
archive_checksum() {
    awk -v wanted="$asset" '
        {
            sub(/\r$/, "")
            if ($2 == wanted || $2 == "*" wanted) {
                count++
                hash=substr($0, 1, 64)
                separator=substr($0, 65, 2)
                if (NF != 2 || length(hash) != 64 || hash ~ /[^0-9a-fA-F]/ ||
                    (separator != "  " && separator != " *") ||
                    substr($0, 67) != wanted) bad=1
            }
        }
        END { if (bad || count != 1) exit 1; print hash }
    '
}
expected=$(archive_checksum < "$stage/SHA256SUMS") ||
    fail 'SHA256SUMS must contain exactly one valid archive record'
(cd "$stage" && printf '%s  %s\n' "$expected" "$asset" | sha256sum -c -) ||
    fail 'archive checksum verification failed'

# Inventory before extraction: required runtime files plus known documentation.
# Reject unsafe components, duplicate paths (including file/dir collisions),
# unknown top-level content, links and special files. Root may be implicit.
validate_paths() {
    awk -v root="$bundle" '
        {
            path=$0
            directory=(sub(/\/$/, "", path) == 1)
            if (++seen[path] != 1) bad=1
            n=split(path, part, "/")
            for (i=1; i<=n; i++) {
                if (part[i] == "." || part[i] == ".." ||
                    part[i] !~ /^[A-Za-z0-9._+-]+$/) bad=1
            }
            if (part[1] != root) { bad=1; next }
            if (n == 1 && directory) next
            if (n == 2 && !directory &&
                (part[2] == "install.sh" || part[2] == "vpskit-linux-amd64" ||
                 part[2] == "vpskit-linux-arm64" || part[2] == "SHA256SUMS")) { required++; next }
            if (n == 2 && !directory &&
                (part[2] == "README.md" || part[2] == "LICENSE" ||
                 part[2] == "THIRD-PARTY-NOTICES.md" || part[2] == "CHANGELOG.md" ||
                 part[2] == "TEST-REPORT.md")) next
            if (n >= 2 && (part[2] == "docs" || part[2] == "evidence" || part[2] == "third-party") &&
                (n > 2 || directory)) next
            bad=1
        }
        END { if (bad || required != 4) exit 1 }
    '
}
validate_types() {
    awk '
        {
            type=substr($0, 1, 1)
            directory=($NF ~ /\/$/)
            if ((type == "d" && directory) || (type == "-" && !directory)) next
            bad=1
        }
        END { if (bad || NR == 0) exit 1 }
    '
}
# -P in read-only listings exposes absolute paths instead of stripping the slash.
tar -P -tzf "$stage/$asset" > "$stage/paths" || fail 'cannot list release archive'
validate_paths < "$stage/paths" || fail 'archive has unexpected, duplicate or missing paths'
tar -P -tvzf "$stage/$asset" > "$stage/types" || fail 'cannot inspect archive entry types'
validate_types < "$stage/types" || fail 'archive must contain regular files only, with no links or special files'
mkdir "$stage/unpack" || fail 'cannot create extraction directory'
tar -xzf "$stage/$asset" -C "$stage/unpack" --no-same-owner --no-same-permissions ||
    fail 'cannot safely extract bundle (tar must support --no-same-owner and --no-same-permissions)'
bundle_dir=$stage/unpack/$bundle
[ -d "$bundle_dir" ] && [ ! -L "$bundle_dir" ] || fail 'invalid extracted bundle root'
chmod 700 "$bundle_dir" || fail 'cannot secure extracted directory'
for name in install.sh vpskit-linux-amd64 vpskit-linux-arm64 SHA256SUMS; do
    [ -f "$bundle_dir/$name" ] && [ ! -L "$bundle_dir/$name" ] || fail "invalid extracted file: $name"
    chmod 600 "$bundle_dir/$name" || fail "cannot secure extracted file: $name"
done

# Keep a cleanup supervisor: replacing it with exec would discard its EXIT trap.
# Explicit stdin preserves interactive configure; no cd preserves relative args.
(
    trap - 0 HUP INT TERM
    exec sh "$bundle_dir/install.sh" "$@"
) <&0 &
installer_pid=$!
status=0
wait "$installer_pid" || status=$?
installer_pid=
exit "$status"
