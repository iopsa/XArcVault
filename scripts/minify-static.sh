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
#   DST_DIR is created fresh (it must not exist at all —
#   round 37: an existing empty DST_DIR used to be rmdir-ed
#   before the publish rename, leaving a window where the
#   destination was absent and a crash/race could lose it;
#   refusing it keeps publish a single atomic rename onto
#   an absent path. Both automated callers already pass an
#   absent destination — the Dockerfile's /static-min and
#   build-release.sh's ${stage}/static — so only a manual
#   run that pre-created the directory must remove it
#   first, which the error message says). DST_DIR must not
#   be SRC_DIR or inside it, and is published by a
#   no-replace rename from a staging directory next to it:
#   a failed run leaves DST_DIR absent, never a
#   half-minified tree that looks deployable (round 36),
#   and a DST_DIR created during minification is refused,
#   never nested into or overwritten (round 38, see the
#   publish step for the exact guarantee and its residual).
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
# font URLs external (they are served, not bundled). HTML
# is minified conservatively with Bun's HTMLRewriter (a
# real HTML parser, not regex): comments are removed and
# whitespace-only text between tags collapses to a single
# space -- never removed outright, so inline spacing is
# preserved -- while tags, attributes, entities and
# non-whitespace text pass through byte-identical. It
# refuses (fail-closed, below) HTML whose whitespace is
# significant or executable: <pre>, <textarea>, <style>,
# inline <script> content, conditional comments. JS/CSS/
# HTML in subdirectories are minified too, recursively
# (round 36); before that only the top level was, so a
# future static/<dir>/x.js would have shipped readable
# unnoticed.
#
# Fail-closed: a missing/wrong-version Bun, a parse error, a
# symlink, special file (FIFO/device/socket) or dot-entry
# (.env, .DS_Store, .git/..., .hidden.js) inside SRC_DIR, an
# existing DST_DIR, or an output that is not smaller than
# its input aborts the build/deploy. Dot-entries are refused
# rather than silently dropped or copied: the panel assets
# have no legitimate dotfile, so one appearing is an
# accident (editor/OS droppings, a stray secret file) that
# must not ride into the tarball/image unnoticed — remove it
# from SRC_DIR and re-run. There is no silent fallback to
# shipping unminified assets. JS/CSS extensions match
# case-insensitively and include .mjs/.cjs, so no script or
# stylesheet ships readable merely for its spelling.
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
if [ -e "$dst" ]; then
  echo "error: destination $dst already exists; remove it first (publish is a single rename onto an absent path, so even an empty directory is refused)" >&2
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

# Special files are refused too (round 37), alongside the
# symlink check above: cp -r would hang forever reading a
# FIFO with no writer, and a device/socket has no business
# in the panel assets either. find only stats entries here,
# it never opens them, so the check itself cannot hang.
# (Symlinks are already refused above, so anything that is
# neither a regular file nor a directory is special.)
if [ -n "$(find "$src_abs" ! -type f ! -type d -print | head -n 1)" ]; then
  echo "error: source $src contains a special file (FIFO/device/socket); refusing to copy it" >&2
  exit 1
fi

# Dot-entries are refused (infra audit low): "cp -r src/."
# below copies dotfiles/dot-directories too, so a stray
# .env, .DS_Store or .git inside static/ used to ride into
# the release tarball / Docker image. The panel has no
# legitimate dotfile asset, so fail closed and name the
# offender instead of silently dropping (or shipping) it.
# -mindepth 1 keeps a source directory that is itself a
# dot-name (e.g. ".static-src") legal; only entries inside
# it are refused.
dot_entry=$(find "$src_abs" -mindepth 1 -name '.*' -print | head -n 1)
if [ -n "$dot_entry" ]; then
  echo "error: source $src contains dot-entry $dot_entry; refusing to ship dotfiles (remove it from the source tree and re-run)" >&2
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
if [ -L "$dst_abs" ] || [ -e "$dst_abs" ]; then
  echo "error: destination $dst already exists; remove it first (publish is a single rename onto an absent path, so even an empty directory is refused)" >&2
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

# Minifier temp output goes in a unique mktemp directory in
# the staging root (round 37), never at a fixed name beside
# the input: a source file literally named x.js.tmp.js used
# to be overwritten by x.js's temp output and then minified
# in its place, silently dropping the real x.js.tmp.js from
# the output. The temp file keeps a real .js/.css name
# inside that directory so Bun/Node still recognise it, and
# the directory is removed before publish.
minify_js() {
  _f=$1
  _tmpdir=$(mktemp -d "$staging/.minify-tmp.XXXXXX")
  _tmp="$_tmpdir/out.js"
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
    rm -rf "$_tmpdir"
    exit 1
  fi
  mv "$_tmp" "$_f"
  rm -rf "$_tmpdir"
  echo "minify-static: ${_f#"$staging"/} $_before -> $_after bytes"
}

minify_css() {
  _f=$1
  _tmpdir=$(mktemp -d "$staging/.minify-tmp.XXXXXX")
  _tmp="$_tmpdir/out.css"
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
    rm -rf "$_tmpdir"
    exit 1
  fi
  mv "$_tmp" "$_f"
  rm -rf "$_tmpdir"
  echo "minify-static: ${_f#"$staging"/} $_before -> $_after bytes"
}

minify_html() {
  _f=$1
  _tmpdir=$(mktemp -d "$staging/.minify-tmp.XXXXXX")
  _tmp="$_tmpdir/out.html"
  # Conservative HTML minify via the pinned Bun runtime
  # (HTMLRewriter is a parser: attribute values containing
  # "> <" or comment-like text cannot be mangled the way a
  # regex pass could). Paths travel via the environment,
  # like the publish fallback below, never interpolated
  # into the code. Fail closed on whitespace-significant
  # or executable content the transform is not proven
  # for, and verify the id/src/href sequences survive
  # byte-identical -- a minifier surprise must abort the
  # deploy, not ship a broken shell.
  if ! MINIFY_HTML_IN=$_f MINIFY_HTML_OUT=$_tmp bun -e '
const fs = require("fs");
const html = fs.readFileSync(process.env.MINIFY_HTML_IN, "utf8");
const refuse = (why) => {
  console.error("error: refusing to minify HTML with " + why);
  process.exit(1);
};
if (/<(pre|textarea|style)[\s>]/i.test(html)) {
  refuse("<pre>/<textarea>/<style> (whitespace-significant)");
}
if (/<!--\[if/i.test(html)) refuse("conditional comments");
for (const m of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)) {
  if (m[1].trim() !== "") refuse("inline <script> content");
}
const grab = (s, re) => [...s.matchAll(re)].map((m) => m[1]);
const before = ["id", "src", "href"].map((a) =>
  grab(html, new RegExp("\\b" + a + "=\"([^\"]*)\"", "g")));
const rewriter = new HTMLRewriter().onDocument({
  comments(c) { c.remove(); },
  text(t) { if (/^\s+$/.test(t.text)) t.replace(" "); },
});
rewriter.transform(new Response(html)).text().then((text) => {
  const out = text.trim() + "\n";
  const after = ["id", "src", "href"].map((a) =>
    grab(out, new RegExp("\\b" + a + "=\"([^\"]*)\"", "g")));
  if (JSON.stringify(before) !== JSON.stringify(after)) {
    refuse("id/src/href changed by minification");
  }
  if (/^<!DOCTYPE/i.test(html) && !/^<!DOCTYPE/i.test(out)) {
    refuse("doctype lost by minification");
  }
  fs.writeFileSync(process.env.MINIFY_HTML_OUT, out);
}).catch((err) => { console.error(err); process.exit(1); });
'; then
    rm -rf "$_tmpdir"
    echo "error: HTML minification failed for $_f; aborting" >&2
    exit 1
  fi
  _before=$(wc -c < "$_f")
  _after=$(wc -c < "$_tmp")
  if [ "$_after" -ge "$_before" ]; then
    echo "error: minified $_f is not smaller ($_before -> $_after); aborting" >&2
    rm -rf "$_tmpdir"
    exit 1
  fi
  mv "$_tmp" "$_f"
  rm -rf "$_tmpdir"
  echo "minify-static: ${_f#"$staging"/} $_before -> $_after bytes"
}

# Recurse into subdirectories (round 36) so no script,
# stylesheet or HTML page anywhere in the tree ships
# unminified.
# Extensions match case-insensitively and cover .mjs/.cjs
# as well as .js (infra audit low: "app.JS" and "mod.mjs"
# used to ship readable). Dot-entries cannot occur here —
# they are refused in the source checks above — but the
# dot globs stay so the staging root's own .minify-tmp.*
# directories (created and removed per file by minify_*,
# round 37) are never mistaken for inputs if one is ever
# present at expansion time; the glob list is expanded
# before the loop body runs. A source file named
# *.tmp.js/*.tmp.css is an ordinary input and is minified
# like any other.
minify_tree() {
  for _entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    [ -e "$_entry" ] || continue
    if [ -d "$_entry" ]; then
      minify_tree "$_entry"
    else
      case $_entry in
        *.[jJ][sS]|*.[mM][jJ][sS]|*.[cC][jJ][sS]) minify_js "$_entry" ;;
        *.[cC][sS][sS]) minify_css "$_entry" ;;
        *.[hH][tT][mM][lL]|*.[hH][tT][mM]) minify_html "$_entry" ;;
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

# Publish: the destination was verified absent above and
# is re-checked here (round 37) — if something created it
# meanwhile, abort with staging cleaned and the destination
# untouched rather than nesting the staging tree inside it
# (plain mv onto an existing directory) or removing it
# first (the old rmdir-then-mv window where the
# destination was absent).
#
# The re-check alone is still a TOCTOU race (round 38):
# the destination could appear between it and the rename,
# and plain mv would then nest staging inside it. So
# publish with mv -T -n: -T treats the destination as a
# plain path, never a container directory, and -n refuses
# to replace anything already there. Where the mv
# implementation and kernel/filesystem support it, -n is
# renameat2(RENAME_NOREPLACE), making check-and-rename
# one atomic step; BusyBox mv (the Alpine Docker stage)
# checks then renames in userspace, so a destination
# appearing in that much smaller window is still refused
# by rename(2) itself — unless it is an empty directory,
# which rename(2) would atomically replace. Both mv
# flavours exit 0 when -n refuses, so a staging directory
# that still exists after the mv is the refusal signal,
# checked below.
#
# An mv without -T/-n (neither GNU nor BusyBox) errors out
# before moving anything; then, and only while the
# destination is still absent, fall back to rename(2)
# directly via the pinned Bun. That never nests and fails
# on an existing file, symlink, or non-empty directory;
# only the empty-directory race above can replace, as
# with BusyBox. There is no portable shell spelling of
# RENAME_NOREPLACE beyond mv -n, so that residual is
# documented here rather than papered over.
if [ -e "$dst_abs" ] || [ -L "$dst_abs" ]; then
  echo "error: destination $dst appeared during minification; refusing to publish over it" >&2
  exit 1
fi
if ! mv -T -n "$staging" "$dst_abs" 2>/dev/null &&
   [ -d "$staging" ] && [ ! -e "$dst_abs" ] && [ ! -L "$dst_abs" ]; then
  # Round 39: the fallback rename's failure used to be
  # swallowed by "|| true", leaving only the generic abort
  # below. Capture Bun's output and print it to stderr first,
  # so the real rename error (permission, cross-device, ...)
  # is what the operator sees. Still no-nest/no-overwrite:
  # the rename only runs while the destination is absent,
  # and the staging-still-exists check below still aborts.
  if ! _publish_err=$(MINIFY_PUBLISH_SRC=$staging \
      MINIFY_PUBLISH_DST=$dst_abs bun -e \
      'require("fs").renameSync(process.env.MINIFY_PUBLISH_SRC, process.env.MINIFY_PUBLISH_DST)' 2>&1); then
    [ -z "$_publish_err" ] || printf '%s\n' "$_publish_err" >&2
    echo "error: fallback publish rename via Bun failed (see above)" >&2
  fi
fi
if [ -d "$staging" ]; then
  echo "error: destination $dst appeared during minification or the publish rename failed; refusing to publish over it" >&2
  exit 1
fi
staging=
trap - EXIT INT TERM
echo "minify-static: done -> $dst"
