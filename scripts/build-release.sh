#!/usr/bin/env bash
# Cross-compile release binaries into dist/ with SHA256SUMS.
# Usage: VERSION=v1.3.0 ./scripts/build-release.sh
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
DIST="dist"
rm -rf "$DIST"
mkdir -p "$DIST"

# os/arch pairs shipped per release.
TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/arm64"
)

for target in "${TARGETS[@]}"; do
  os="${target%/*}"
  arch="${target#*/}"
  name="xarchive-${VERSION}-${os}-${arch}"
  stage="$(mktemp -d)"
  bin="xarchive"

  echo "Building ${name}..."
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X xarchive/internal/app.Version=${VERSION}" \
    -o "${stage}/${bin}" .

  # The binary serves static/ from next to itself (or $BASE_DIR).
  cp -r static "${stage}/static"
  cp README.md LICENSE CHANGELOG.md oauth_config.example.json "${stage}/"

  tar -czf "${DIST}/${name}.tar.gz" -C "$stage" .
  rm -rf "$stage"
done

(cd "$DIST" && sha256sum xarchive-* > SHA256SUMS)
echo "Release artifacts in ${DIST}/:"
ls -lh "$DIST"
