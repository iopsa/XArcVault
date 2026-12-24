#!/usr/bin/env bash
# Build a static DriveStash binary, stripped with -ldflags "-s -w",
# plus a deploy-ready staging directory dist-manual/ holding the
# binary and MINIFIED static/ — the same staging the release
# tarball and the Docker image ship (scripts/minify-static.sh,
# needs Bun 1.4.4 exactly; the script fails closed without it,
# so a manual deploy can no longer silently skip minification
# and serve ~2x the asset bytes).
# The version is stamped into internal/app.Version (the variable the
# server logs at startup) — there is no main.version symbol.
# Usage: VERSION=v1.3.2 ./scripts/build.sh
# Deploy by copying dist-manual/drivestash and dist-manual/static/
# together. The ./drivestash binary in the repo root is for local
# runs next to the readable static/ source; do not deploy that
# pairing.
set -euo pipefail
# Predictable binary permissions regardless of the builder's umask
# (a 077 umask must not produce a binary only the builder can run —
# the systemd service runs as the unprivileged drivestash user).
umask 022
cd "$(dirname "$0")/.."

# VERSION validation (infra audit low): an explicitly set
# VERSION must be "dev" or a vX.Y.Z semver (optional
# -prerelease/+build), same rule as scripts/build-release.sh
# (which does not accept "dev") and the Dockerfile. Anything
# else — a bare 1.3.2, a path, shell metacharacters, a stray
# newline — fails here instead of being stamped into the
# binary verbatim. The charset case runs first so the regex
# anchors can never match one line of a multi-line value.
# When VERSION is unset it is derived from git describe
# (v1.3.2, or v1.3.2-3-g<hash> past a tag, both valid); a
# derivation that is not a valid version (bare commit hash,
# no git checkout) falls back to "dev" for local builds.
valid_version() {
  case "$1" in
    dev) return 0 ;;
    ''|*[!0-9A-Za-z.+-]*) return 1 ;;
  esac
  [[ $1 =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]
}
if [ -n "${VERSION:-}" ]; then
  if ! valid_version "$VERSION"; then
    echo "error: VERSION '$VERSION' is invalid; use dev or vX.Y.Z semver (e.g. VERSION=v1.3.2)" >&2
    exit 1
  fi
else
  VERSION="$(git describe --tags --always 2>/dev/null || echo dev)"
  if ! valid_version "$VERSION"; then
    VERSION=dev
  fi
fi

# Toolchain floor (round 34, wording corrected round 35):
# go.mod's "go 1.26.12" line is a FLOOR, not an exact pin
# (there is no toolchain line): any Go >= 1.26.12 builds,
# and with GOTOOLCHAIN=auto (the default) an older local
# go fetches a toolchain satisfying the floor itself.
# govulncheck flags reachable stdlib vulnerabilities in
# older releases, so fail clearly instead of building
# vulnerable or erroring obscurely when the floor cannot
# be met (GOTOOLCHAIN=local with an older go, or a
# pre-toolchain-support go).
require_go_version() {
  local ver major minor patch rest
  ver="$(go env GOVERSION 2>/dev/null || true)"
  ver="${ver#go}"
  major="${ver%%.*}"; rest="${ver#*.}"
  minor="${rest%%.*}"; patch="${rest#*.}"; patch="${patch%%[!0-9]*}"
  case "$major$minor$patch" in
    ""|*[!0-9]*)
      echo "error: could not determine Go version; DriveStash requires Go >= 1.26.12" >&2
      exit 1 ;;
  esac
  if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && { [ "$minor" -lt 26 ] || { [ "$minor" -eq 26 ] && [ "$patch" -lt 12 ]; }; }; }; then
    echo "error: Go $ver is too old; DriveStash requires Go >= 1.26.12 (the go.mod floor). Install Go 1.26.12+ or unset GOTOOLCHAIN=local so a toolchain satisfying the floor is fetched." >&2
    exit 1
  fi
}
require_go_version

# Staging publish, same shape as build-release.sh's dist/
# swap: build into a fresh staging directory and swap it
# into dist-manual/ only after minify + build both
# succeeded, so a failed run never leaves a half-built
# staging tree that looks deployable, and the previous
# dist-manual/ survives a failure untouched. Refuse a
# symlinked or non-directory dist-manual/ outright: the
# swap removes it, and removing through a symlink or
# deleting a regular file the operator parked there is
# never this script's call.
STAGE_OUT="dist-manual"
if [ -L "$STAGE_OUT" ] || { [ -e "$STAGE_OUT" ] && [ ! -d "$STAGE_OUT" ]; }; then
  echo "error: $STAGE_OUT exists and is not a plain directory; refusing to replace it" >&2
  exit 1
fi
stage_tmp="$(mktemp -d .dist-manual-staging.XXXXXX)"
trap 'rm -rf "$stage_tmp"' EXIT

# Minify first: it is the step with the external tool
# requirement (Bun 1.4.4), so fail on that before spending
# time compiling. Same script and flags as the release
# tarball and the Docker image.
./scripts/minify-static.sh static "$stage_tmp/static"

PKG=$(head -1 go.mod | awk '{print $2}')
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X ${PKG}/internal/app.Version=${VERSION}" \
  -o "$stage_tmp/drivestash" .
chmod 755 "$stage_tmp/drivestash"
# mktemp -d is 0700: the staging directory must be readable
# like any deploy output, not locked to the builder.
chmod 755 "$stage_tmp"

# Local-run binary in the repo root, next to the readable
# static/ source (see the header: deploy dist-manual/).
cp "$stage_tmp/drivestash" drivestash
chmod 755 drivestash

rm -rf "$STAGE_OUT"
mv "$stage_tmp" "$STAGE_OUT"
trap - EXIT

echo "OK: ./drivestash ${VERSION} ($(du -h drivestash | cut -f1))"
echo "OK: $STAGE_OUT/ staged (binary + minified static/). Deploy those two together; do not deploy the repo-root binary with the readable static/ source."
