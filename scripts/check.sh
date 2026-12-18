#!/usr/bin/env bash
# Local/CI checks for XArchive: formatting, vet, tests, frontend syntax.
# Run before pushing: ./scripts/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."

unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  echo "gofmt needed:" >&2
  echo "$unformatted" >&2
  exit 1
fi

go vet ./...
go test ./...

if command -v node >/dev/null 2>&1; then
  node --check static/app.js
fi

echo "OK: gofmt, vet, tests, JS syntax"
