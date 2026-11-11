#!/usr/bin/env bash
# Build binary statis archive-go. Ukuran aset diperkecil dengan -ldflags "-s -w".
set -euo pipefail
cd "$(dirname "$0")/.."

PKG=$(head -1 go.mod | awk '{print $2}')
VERSION=${VERSION:-$(date +%Y%m%d%H%M)}
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=${VERSION}" \
  -o archive-go .

echo "OK: ./archive-go ($(du -h archive-go | cut -f1))"
