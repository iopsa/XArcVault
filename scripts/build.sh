#!/usr/bin/env bash
# Build binary statis XArchive. Ukuran aset diperkecil dengan -ldflags "-s -w".
set -euo pipefail
cd "$(dirname "$0")/.."

PKG=$(head -1 go.mod | awk '{print $2}')
VERSION=${VERSION:-$(date +%Y%m%d%H%M)}
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=${VERSION}" \
  -o xarchive .

echo "OK: ./xarchive ($(du -h xarchive | cut -f1))"
