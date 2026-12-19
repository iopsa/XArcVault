#!/usr/bin/env bash
# Build a static XArcVault binary, stripped with -ldflags "-s -w".
# The version is stamped into internal/app.Version (the variable the
# server logs at startup) — there is no main.version symbol.
# Usage: VERSION=v1.3.2 ./scripts/build.sh
set -euo pipefail
# Predictable binary permissions regardless of the builder's umask
# (a 077 umask must not produce a binary only the builder can run —
# the systemd service runs as the unprivileged xarcvault user).
umask 022
cd "$(dirname "$0")/.."

# Toolchain floor (round 34): go.mod pins go/toolchain 1.26.12 --
# govulncheck flags reachable stdlib vulnerabilities in older
# releases. With GOTOOLCHAIN=auto (the default) the go command
# fetches/uses 1.26.12 itself; fail clearly instead of building
# vulnerable or erroring obscurely when it cannot (GOTOOLCHAIN=local
# with an older go, or a pre-toolchain-support go).
require_go_version() {
  local ver major minor patch rest
  ver="$(go env GOVERSION 2>/dev/null || true)"
  ver="${ver#go}"
  major="${ver%%.*}"; rest="${ver#*.}"
  minor="${rest%%.*}"; patch="${rest#*.}"; patch="${patch%%[!0-9]*}"
  case "$major$minor$patch" in
    ""|*[!0-9]*)
      echo "error: could not determine Go version; XArcVault requires Go >= 1.26.12" >&2
      exit 1 ;;
  esac
  if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && { [ "$minor" -lt 26 ] || { [ "$minor" -eq 26 ] && [ "$patch" -lt 12 ]; }; }; }; then
    echo "error: Go $ver is too old; XArcVault requires Go >= 1.26.12 (go.mod toolchain pin). Install Go 1.26.12+ or unset GOTOOLCHAIN=local so the pinned toolchain is used." >&2
    exit 1
  fi
}
require_go_version

PKG=$(head -1 go.mod | awk '{print $2}')
VERSION=${VERSION:-$(git describe --tags --always 2>/dev/null || date +%Y%m%d%H%M)}
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X ${PKG}/internal/app.Version=${VERSION}" \
  -o xarcvault .
chmod 755 xarcvault

echo "OK: ./xarcvault ${VERSION} ($(du -h xarcvault | cut -f1))"
