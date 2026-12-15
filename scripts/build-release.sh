#!/usr/bin/env bash
# Cross-compile release binaries into dist/ with SHA256SUMS.
# Usage: VERSION=v1.3.2 ./scripts/build-release.sh
# The test suite gates the release: a failing vet/test aborts before any
# artifact is built. Set SKIP_TESTS=1 only for a local dry run.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
DIST="dist"

# Clean up every staging directory even when a build fails midway.
STAGES=()
cleanup() {
  local stage
  for stage in "${STAGES[@]:-}"; do
    if [ -n "$stage" ]; then
      rm -rf "$stage"
    fi
  done
}
trap cleanup EXIT

if [ "${SKIP_TESTS:-0}" != "1" ]; then
  echo "Running go vet + go test (release gate)..."
  go vet ./...
  go test ./...
fi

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
  STAGES+=("$stage")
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

# sha256sum on Linux, shasum on macOS.
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIST" && sha256sum xarchive-* > SHA256SUMS)
else
  (cd "$DIST" && shasum -a 256 xarchive-* > SHA256SUMS)
fi
echo "Release artifacts in ${DIST}/:"
ls -lh "$DIST"
