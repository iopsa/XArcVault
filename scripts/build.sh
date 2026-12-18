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

PKG=$(head -1 go.mod | awk '{print $2}')
VERSION=${VERSION:-$(git describe --tags --always 2>/dev/null || date +%Y%m%d%H%M)}
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X ${PKG}/internal/app.Version=${VERSION}" \
  -o xarcvault .
chmod 755 xarcvault

echo "OK: ./xarcvault ${VERSION} ($(du -h xarcvault | cut -f1))"
