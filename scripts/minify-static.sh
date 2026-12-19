#!/bin/sh
# Minify the static assets for deployment (round 35).
#
# The repository copy of static/ stays readable: tests assert on
# its source patterns and humans debug it. Only the staged copy
# that actually ships (release tarball, Docker image, manual
# deploy to production) is minified, by this script, so every
# deploy path produces the same bytes. Never copy static/ to a
# server by hand without running this first, and never commit
# its output back over the readable source.
#
# Usage: scripts/minify-static.sh SRC_DIR DST_DIR
#   DST_DIR is created fresh (it must not exist or be empty)
#   and must not be SRC_DIR.
#
# Requires Bun (a real JS/CSS parser, not regex rewriting).
# JS is minified for whitespace+syntax only, deliberately
# WITHOUT identifier mangling: the panel scripts share globals
# across files (theme-init, app, passphrase-check), and mangling
# saves only a few KB more while risking cross-file collisions
# and unreadable stack traces. CSS uses full --minify with the
# font URLs external (they are served, not bundled).
#
# Fail-closed: a missing Bun, a parse error, or an output that
# is not smaller than its input aborts the build/deploy. There
# is no silent fallback to shipping unminified assets.
set -eu
umask 022

if [ "$#" -ne 2 ]; then
  echo "usage: $0 SRC_DIR DST_DIR" >&2
  exit 1
fi
src=$1
dst=$2
if [ ! -d "$src" ]; then
  echo "error: source directory $src does not exist" >&2
  exit 1
fi
if [ -e "$dst" ] && [ -n "$(ls -A "$dst" 2>/dev/null)" ]; then
  echo "error: destination $dst exists and is not empty" >&2
  exit 1
fi
# Refuse in-place minification of the readable source.
src_abs=$(cd "$src" && pwd)
case "$dst" in
  /*) dst_abs=$dst ;;
  *) dst_abs=$(pwd)/$dst ;;
esac
if [ "$src_abs" = "$dst_abs" ]; then
  echo "error: destination must differ from source (source stays readable)" >&2
  exit 1
fi
if ! command -v bun >/dev/null 2>&1; then
  echo "error: Bun is required to minify static assets (https://bun.sh); refusing to ship unminified" >&2
  exit 1
fi
echo "minify-static: using Bun $(bun --version)"

mkdir -p "$dst"
cp -r "$src"/. "$dst"/

for f in "$dst"/*.js; do
  [ -e "$f" ] || continue
  tmp="$f.tmp.js"
  bun build "$f" --target=browser \
    --minify-whitespace --minify-syntax \
    --outfile "$tmp" >/dev/null
  # Re-parse the output: a minifier bug must fail the build,
  # not ship broken JS. node --check when available, else
  # Bun's own parser via a throwaway build.
  if command -v node >/dev/null 2>&1; then
    node --check "$tmp"
  else
    bun build "$tmp" --target=browser --outfile "$tmp.check" >/dev/null
    rm -f "$tmp.check"
  fi
  before=$(wc -c < "$f")
  after=$(wc -c < "$tmp")
  if [ "$after" -ge "$before" ]; then
    echo "error: minified $f is not smaller ($before -> $after); aborting" >&2
    rm -f "$tmp"
    exit 1
  fi
  mv "$tmp" "$f"
  echo "minify-static: $(basename "$f") $before -> $after bytes"
done

for f in "$dst"/*.css; do
  [ -e "$f" ] || continue
  tmp="$f.tmp.css"
  bun build "$f" --minify --external "/fonts/*" \
    --outfile "$tmp" >/dev/null
  before=$(wc -c < "$f")
  after=$(wc -c < "$tmp")
  if [ "$after" -ge "$before" ]; then
    echo "error: minified $f is not smaller ($before -> $after); aborting" >&2
    rm -f "$tmp"
    exit 1
  fi
  mv "$tmp" "$f"
  echo "minify-static: $(basename "$f") $before -> $after bytes"
done

chmod -R a+rX "$dst"
echo "minify-static: done -> $dst"
