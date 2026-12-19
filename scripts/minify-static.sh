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
#   DST_DIR is created fresh (it must not exist or be empty),
#   must not be SRC_DIR or inside it, and is published by
#   rename from a staging directory next to it: a failed run
#   leaves DST_DIR absent/empty, never a half-minified tree
#   that looks deployable (round 36).
#
# Requires Bun 1.4.4 exactly — the version pinned in the
# Dockerfile minify stage (oven/bun:1.4.4-alpine). A different
# Bun could emit different bytes than the Docker/release path,
# so any other version fails closed instead of silently
# shipping a third variant (round 36). Bun is a real JS/CSS
# parser, not regex rewriting. JS is minified for
# whitespace+syntax only, deliberately WITHOUT identifier
# mangling: the panel scripts share globals across files
# (theme-init, app, passphrase-check), and mangling saves only
# a few KB more while risking cross-file collisions and
# unreadable stack traces. CSS uses full --minify with the
# font URLs external (they are served, not bundled). JS/CSS
# in subdirectories are minified too, recursively (round 36);
# before that only the top level was, so a future
# static/<dir>/x.js would have shipped readable unnoticed.
#
# Fail-closed: a missing/wrong-version Bun, a parse error, a
# symlink inside SRC_DIR, or an output that is not smaller
# than its input aborts the build/deploy. There is no silent
# fallback to shipping unminified assets.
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
if [ -L "$dst" ]; then
  echo "error: destination $dst is a symlink; refusing to publish through it" >&2
  exit 1
fi
if [ -e "$dst" ] && [ ! -d "$dst" ]; then
  echo "error: destination $dst exists and is not a directory" >&2
  exit 1
fi
if [ -d "$dst" ] && [ -n "$(ls -A "$dst" 2>/dev/null)" ]; then
  echo "error: destination $dst exists and is not empty" >&2
  exit 1
fi

# Canonicalize a path for the in-place guard (round 36): make
# it absolute, resolve symlinks of the longest existing
# ancestor physically (cd + pwd -P), then apply any remaining
# components (which do not exist yet, so cannot be symlinks)
# lexically, honouring "." and "..". This closes the alias
# bypasses the old string comparison allowed: "static/.",
# "./static", "static//", "static/../static", and a symlink
# pointing at the source all canonicalize to the source.
# Portable POSIX sh only — the Docker minify stage is Alpine
# (busybox), where GNU realpath -m is not guaranteed.
canon_path() {
  case $1 in
    /*) _p=$1 ;;
    *) _p=$(pwd -P)/$1 ;;
  esac
  _suffix=
  while [ ! -d "$_p" ]; do
    _base=${_p##*/}
    _p=${_p%/*}
    [ -n "$_p" ] || _p=/
    case $_base in
      ''|.) ;;
      *) _suffix=/$_base$_suffix ;;
    esac
  done
  _resolved=$(cd "$_p" && pwd -P)
  while [ -n "$_suffix" ]; do
    _suffix=${_suffix#/}
    case $_suffix in
      */*) _comp=${_suffix%%/*}; _suffix=/${_suffix#*/} ;;
      *) _comp=$_suffix; _suffix= ;;
    esac
    case $_comp in
      ''|.) ;;
      ..)
        _resolved=${_resolved%/*}
        [ -n "$_resolved" ] || _resolved=/
        ;;
      *)
        if [ "$_resolved" = / ]; then
          _resolved=/$_comp
        else
          _resolved=$_resolved/$_comp
        fi
        ;;
    esac
  done
  printf '%s\n' "$_resolved"
}

# Refuse in-place minification of the readable source, under
# any alias, and refuse a destination inside the source (the
# staging/publish step would write into the tree being read).
guard_dst_outside_src() {
  _src_prefix=$src_abs
  [ "$src_abs" = / ] || _src_prefix=$src_abs/
  case $dst_abs in
    "$src_abs"|"$_src_prefix"*)
      echo "error: destination $dst resolves to $dst_abs, which is the source $src_abs or inside it (source stays readable)" >&2
      exit 1
      ;;
  esac
}
src_abs=$(canon_path "$src")
dst_abs=$(canon_path "$dst")
guard_dst_outside_src

if ! command -v bun >/dev/null 2>&1; then
  echo "error: Bun 1.4.4 is required to minify static assets (https://bun.sh); refusing to ship unminified" >&2
  exit 1
fi
bun_version=$(bun --version)
if [ "$bun_version" != "1.4.4" ]; then
  echo "error: Bun $bun_version found, but minification is pinned to Bun 1.4.4 (Dockerfile oven/bun:1.4.4-alpine) so every deploy path emits the same bytes; refusing to ship a different variant" >&2
  exit 1
fi
echo "minify-static: using Bun $bun_version"

# Is there a real Node for the independent re-parse below?
# The oven/bun image ships a "node" shim that is really Bun:
# `node --check file.js` there EXECUTES the file instead of
# syntax-checking it (found round 36 by running this script
# in the pinned minify image — the Docker stage would have
# failed on window-is-not-defined). Only trust node when it
# is not Bun in disguise.
have_real_node=0
if command -v node >/dev/null 2>&1 &&
   node -e 'process.exit(process.versions && process.versions.bun ? 1 : 0)' >/dev/null 2>&1; then
  have_real_node=1
fi

# Symlinks inside the source are refused (round 36): copying
# or chmod-ing through one could read/write outside the
# staging tree, and the panel assets have no business being
# links. Fail closed rather than guess.
if [ -n "$(find "$src_abs" -type l -print | head -n 1)" ]; then
  echo "error: source $src contains a symlink; refusing to minify through it" >&2
  exit 1
fi

# Build in a staging directory next to the destination and
# publish by rename (round 36): the destination only ever
# appears complete. Staging is a sibling, so the rename stays
# on one filesystem; the guard above keeps both outside the
# source tree.
dst_parent=${dst_abs%/*}
[ -n "$dst_parent" ] || dst_parent=/
mkdir -p "$dst_parent"
# Re-canonicalize now that the parent exists, and re-run the
# guard, so a parent created/resolved differently than the
# lexical pass assumed cannot slip the destination into the
# source.
dst_abs=$(canon_path "$dst_abs")
guard_dst_outside_src
if [ -L "$dst_abs" ] || { [ -e "$dst_abs" ] && [ ! -d "$dst_abs" ]; } ||
   { [ -d "$dst_abs" ] && [ -n "$(ls -A "$dst_abs" 2>/dev/null)" ]; }; then
  echo "error: destination $dst exists and is not an empty directory" >&2
  exit 1
fi
dst_parent=${dst_abs%/*}
[ -n "$dst_parent" ] || dst_parent=/
staging=$(mktemp -d "$dst_parent/.minify-static.XXXXXX")
cleanup_staging() {
  if [ -n "${staging:-}" ] && [ -d "$staging" ]; then
    rm -rf "$staging"
  fi
}
trap cleanup_staging EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp -r "$src_abs"/. "$staging"/

minify_js() {
  _f=$1
  _tmp="$_f.tmp.js"
  bun build "$_f" --target=browser \
    --minify-whitespace --minify-syntax \
    --outfile "$_tmp" >/dev/null
  # Re-parse the output: a minifier bug must fail the build,
  # not ship broken JS. node --check when available, else
  # Bun's own parser via a throwaway build.
  if [ "$have_real_node" -eq 1 ]; then
    node --check "$_tmp"
  else
    bun build "$_tmp" --target=browser --outfile "$_tmp.check" >/dev/null
    rm -f "$_tmp.check"
  fi
  _before=$(wc -c < "$_f")
  _after=$(wc -c < "$_tmp")
  if [ "$_after" -ge "$_before" ]; then
    echo "error: minified $_f is not smaller ($_before -> $_after); aborting" >&2
    rm -f "$_tmp"
    exit 1
  fi
  mv "$_tmp" "$_f"
  echo "minify-static: ${_f#"$staging"/} $_before -> $_after bytes"
}

minify_css() {
  _f=$1
  _tmp="$_f.tmp.css"
  bun build "$_f" --minify --external "/fonts/*" \
    --outfile "$_tmp" >/dev/null
  # Re-parse the output like the JS path (round 36): a
  # minifier bug must fail the build, not ship broken CSS.
  bun build "$_tmp" --external "/fonts/*" \
    --outfile "$_tmp.check" >/dev/null
  rm -f "$_tmp.check"
  _before=$(wc -c < "$_f")
  _after=$(wc -c < "$_tmp")
  if [ "$_after" -ge "$_before" ]; then
    echo "error: minified $_f is not smaller ($_before -> $_after); aborting" >&2
    rm -f "$_tmp"
    exit 1
  fi
  mv "$_tmp" "$_f"
  echo "minify-static: ${_f#"$staging"/} $_before -> $_after bytes"
}

# Recurse into subdirectories (round 36), dot-entries
# included, so no .js/.css anywhere in the tree ships
# unminified. The glob list is expanded before the loop
# body runs, so the *.tmp.* files minify_* creates beside
# its input are never visited as inputs themselves.
minify_tree() {
  for _entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    [ -e "$_entry" ] || continue
    if [ -d "$_entry" ]; then
      minify_tree "$_entry"
    else
      case $_entry in
        *.js) minify_js "$_entry" ;;
        *.css) minify_css "$_entry" ;;
      esac
    fi
  done
}
minify_tree "$staging"

# Normalize permissions without following links (there are
# none — refused above — but find -type keeps it that way by
# construction): everything world-readable, directories and
# any already-executable file executable. This also lifts
# the mktemp staging root from 0700 to a+rX.
find "$staging" \( -type d -o -type f \) -exec chmod a+rX {} +

# Publish: the destination was verified absent-or-empty
# above; rmdir fails (aborting, staging cleaned, destination
# untouched) if something filled it meanwhile. The rename
# itself is atomic on the shared parent filesystem.
if [ -d "$dst_abs" ]; then
  rmdir "$dst_abs"
fi
mv "$staging" "$dst_abs"
staging=
trap - EXIT INT TERM
echo "minify-static: done -> $dst"
