#!/usr/bin/env bash
# Cross-compile release binaries into dist/ with SHA256SUMS.
# Usage: VERSION=v1.3.2 ./scripts/build-release.sh
# Requires Bun: the staged static/ in each tarball is minified
# by scripts/minify-static.sh (round 35; the repo copy stays
# readable). The script fails closed without Bun.
# The test suite gates the release: a failing vet/test aborts before any
# artifact is built. Set SKIP_TESTS=1 only for a local dry run.
#
# Artifacts are built into a staging directory and swapped into dist/
# only after every target + SHA256SUMS succeeded, so a failed or
# interrupted run never leaves a half-built dist/ that looks like a
# release, and stale tarballs from a previous version/target set can
# never leak into SHA256SUMS.
set -euo pipefail
# Predictable artifact permissions regardless of the builder's
# umask (a 077 umask must not produce unreadable release files).
umask 022
cd "$(dirname "$0")/.."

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
      echo "error: could not determine Go version; XArcVault requires Go >= 1.26.12" >&2
      exit 1 ;;
  esac
  if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && { [ "$minor" -lt 26 ] || { [ "$minor" -eq 26 ] && [ "$patch" -lt 12 ]; }; }; }; then
    echo "error: Go $ver is too old; XArcVault requires Go >= 1.26.12 (the go.mod floor). Install Go 1.26.12+ or unset GOTOOLCHAIN=local so a toolchain satisfying the floor is fetched." >&2
    exit 1
  fi
}
require_go_version

VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
DIST="dist"

# Clean stale staging dirs from crashed/interrupted previous runs.
rm -rf .dist-staging.*

# Clean up every staging directory even when a build fails midway.
STAGES=()
OUT_STAGE=""
cleanup() {
  local stage
  for stage in "${STAGES[@]:-}"; do
    if [ -n "$stage" ]; then
      rm -rf "$stage"
    fi
  done
  if [ -n "$OUT_STAGE" ]; then
    rm -rf "$OUT_STAGE"
  fi
}
trap cleanup EXIT

if [ "${SKIP_TESTS:-0}" != "1" ]; then
  echo "Running go vet + go test (release gate)..."
  go vet ./...
  go test ./...
fi

OUT_STAGE="$(mktemp -d .dist-staging.XXXXXX)"

# os/arch pairs shipped per release.
TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/arm64"
)

ARTIFACTS=()
for target in "${TARGETS[@]}"; do
  os="${target%/*}"
  arch="${target#*/}"
  name="xarcvault-${VERSION}-${os}-${arch}"
  stage="$(mktemp -d)"
  STAGES+=("$stage")
  bin="xarcvault"

  echo "Building ${name}..."
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X xarcvault/internal/app.Version=${VERSION}" \
    -o "${stage}/${bin}" .

  # The binary serves static/ from next to itself (or $BASE_DIR).
  # Ship the minified copy (round 35), never the readable source.
  ./scripts/minify-static.sh static "${stage}/static"
  cp README.md LICENSE CHANGELOG.md oauth_config.example.json "${stage}/"
  # Ship the systemd unit and the build scripts so a tarball install
  # is complete without a source checkout (README's systemd install
  # copies deploy/xarcvault.service out of the extracted tarball).
  # Scripts are named explicitly, not globbed: a stray local script
  # in scripts/ must never leak into a release tarball.
  mkdir -p "${stage}/deploy" "${stage}/scripts"
  cp deploy/xarcvault.service "${stage}/deploy/"
  cp scripts/build.sh scripts/build-release.sh scripts/minify-static.sh "${stage}/scripts/"

  # mktemp -d stages are 0700 and cp -r preserves source modes
  # (the repo may be 660/770): normalize the whole stage so the
  # tarball extracts world-readable with the binary executable.
  chmod -R a+rX "$stage"
  chmod 755 "${stage}/xarcvault" "${stage}/scripts/"*.sh
  chmod 755 "$stage"
  tar -czf "${OUT_STAGE}/${name}.tar.gz" -C "$stage" .
  ARTIFACTS+=("${name}.tar.gz")
  rm -rf "$stage"
done

# SHA256SUMS covers exactly the artifacts built above — never a glob,
# so nothing stale can be listed (or a fresh artifact silently missed).
# sha256sum on Linux, shasum on macOS.
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_STAGE" && sha256sum "${ARTIFACTS[@]}" > SHA256SUMS)
else
  (cd "$OUT_STAGE" && shasum -a 256 "${ARTIFACTS[@]}" > SHA256SUMS)
fi

# Artifacts + checksums are plain downloadable files: 644 exactly,
# whatever the umask/cp left behind.
chmod 644 "${OUT_STAGE}"/*.tar.gz "${OUT_STAGE}/SHA256SUMS"

# Verify the staged set is complete before publishing it as dist/.
for artifact in "${ARTIFACTS[@]}" SHA256SUMS; do
  if [ ! -s "${OUT_STAGE}/${artifact}" ]; then
    echo "error: staged artifact ${artifact} is missing or empty; dist/ left untouched" >&2
    exit 1
  fi
done

# mktemp -d is 0700: dist/ must be readable like any release output
# directory (a web server / other user serving the artifacts), not
# locked to the builder.
chmod 755 "$OUT_STAGE"

# Swap: only now does the previous dist/ go away.
rm -rf "$DIST"
mv "$OUT_STAGE" "$DIST"
OUT_STAGE=""
chmod 755 "$DIST"
chmod 644 "$DIST"/*.tar.gz "$DIST/SHA256SUMS"

echo "Release artifacts in ${DIST}/:"
ls -lh "$DIST"
