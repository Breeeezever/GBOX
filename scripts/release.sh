#!/bin/sh
# Usage: sh scripts/release.sh [vVERSION] (requires Go and standard Linux tools).
set -eu
umask 022

fail() { printf 'release: %s\n' "$*" >&2; exit 1; }
[ "$#" -le 1 ] || fail 'usage: sh scripts/release.sh [vVERSION]'
for utility in go tar sha256sum mktemp find sort cp chmod mkdir rm sed dirname; do
    command -v "$utility" >/dev/null 2>&1 || fail "missing required utility: $utility"
done
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$repo"
version=$(sed -n 's/^const Version = "\([^"]*\)"$/\1/p' internal/model/model.go)
case "$version" in
    ''|[!0-9]*|*[!0-9A-Za-z.+-]*) fail 'cannot read a safe model.Version' ;;
esac
[ "${1:-v$version}" = "v$version" ] || fail "tag must equal v$version (model.Version)"

check_dist() {
    [ ! -L dist ] || fail 'dist must not be a symlink'
    if [ -e dist ]; then
        [ -d dist ] || fail 'dist must be a directory'
        [ -z "$(find dist -mindepth 1 -maxdepth 1 -print -quit)" ] ||
            fail 'dist is not empty; move existing artifacts before packaging'
    fi
}
check_dist
for item in install.sh README.md CHANGELOG.md TEST-REPORT.md LICENSE THIRD-PARTY-NOTICES.md docs evidence third-party; do
    [ -e "$item" ] || fail "missing release input: $item"
done

channel=${GBOX_CHANNEL:-preview}
commit=unknown
if command -v git >/dev/null 2>&1 && git rev-parse --verify HEAD >/dev/null 2>&1; then
    commit=$(git rev-parse --verify HEAD)
    if [ -n "$(git status --porcelain)" ]; then commit=$commit-dirty; fi
fi
case "$channel" in
    preview) ;;
    stable)
        [ "$commit" != unknown ] && [ "$commit" = "${GITHUB_SHA:-}" ] && [ "${GITHUB_REF:-}" = "refs/tags/v$version" ] ||
            fail 'stable packages require a clean tagged release checkout' ;;
    *) fail 'unknown build channel' ;;
esac
ldflags="-X vpskit/internal/updater.channel=$channel -X vpskit/internal/updater.commit=$commit"
name=GBOX-$version
archive=$name-linux-amd64-arm64.tar.gz
stage=$(mktemp -d "${TMPDIR:-/tmp}/gbox-release.XXXXXX")
trap 'rm -rf "$stage"' 0
trap 'exit 1' HUP INT TERM
bundle=$stage/$name
mkdir -p "$bundle"
for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build \
        -mod=readonly -trimpath -buildvcs=false -ldflags "$ldflags" \
        -o "$bundle/vpskit-linux-$arch" ./cmd/vpskit
done
for item in install.sh README.md CHANGELOG.md TEST-REPORT.md LICENSE THIRD-PARTY-NOTICES.md docs evidence third-party; do
    cp -R "$item" "$bundle/$item"
done
# Older source trees keep the license texts only in third-party/.
if [ ! -d "$bundle/docs/licenses" ]; then
    mkdir -p "$bundle/docs/licenses"
    cp -R third-party/. "$bundle/docs/licenses/"
fi
chmod 755 "$bundle/install.sh" "$bundle/vpskit-linux-amd64" "$bundle/vpskit-linux-arm64"
(
    cd "$bundle"
    # Bare binary names are required by install.sh's manifest parser.
    find . -type f ! -name SHA256SUMS -print | LC_ALL=C sort |
        while IFS= read -r file; do
            sha256sum "${file#./}" || exit 1
        done > SHA256SUMS
    sha256sum -c SHA256SUMS
)
tar -czf "$stage/$archive" -C "$stage" "$name"
(cd "$stage" && sha256sum "$archive" > SHA256SUMS)
check_dist
mkdir -p dist
cp "$stage/$archive" "dist/$archive"
cp "$stage/SHA256SUMS" dist/SHA256SUMS
printf 'Created dist/%s and dist/SHA256SUMS\n' "$archive"
