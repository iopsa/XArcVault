# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The syntax frontend and base images are pinned to exact
# patch releases (and digests, verified against Docker Hub
# 2026-12-19; the floating dockerfile:1 tag resolved to
# 1.29.0 at that digest) so a rebuild cannot silently pick
# up a different frontend, toolchain, or userland. Bump
# deliberately: the Go patch level matters — govulncheck flags
# 41 reachable standard-library vulnerabilities in go1.26.0 that
# are fixed by go1.26.12.
FROM golang:1.26.12-alpine3.25@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
# VERSION must be "dev" (the default) or a vX.Y.Z semver
# (optional -prerelease/+build), same rule as
# scripts/build.sh and scripts/build-release.sh: an
# unvalidated value would be stamped into the binary
# verbatim. The charset case runs first so the grep below
# can never match one line of a multi-line value.
RUN case "$VERSION" in \
      dev) ;; \
      *[!0-9A-Za-z.+-]*|'') \
        echo "error: VERSION '$VERSION' is invalid; use dev or vX.Y.Z (e.g. --build-arg VERSION=v1.5.5)" >&2; exit 1 ;; \
      *) printf '%s' "$VERSION" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$' \
        || { echo "error: VERSION '$VERSION' is invalid; use dev or vX.Y.Z (e.g. --build-arg VERSION=v1.5.5)" >&2; exit 1; } ;; \
    esac
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X drivestash/internal/app.Version=${VERSION}" \
    -o /drivestash .

# Minify stage (round 35): the image ships minified static
# assets, same script and flags as the release tarball and the
# manual deploy. Bun is pinned by digest like the other bases;
# it is a build-time tool only, nothing of it reaches the
# final image. The repo copy of static/ stays readable.
FROM oven/bun:1.4.4-alpine@sha256:4cf82f5686b196504fe119db3fcd9185b191f82ece82c40680e597228ec6070a AS minify
WORKDIR /src
COPY static ./static
COPY scripts/minify-static.sh ./scripts/minify-static.sh
RUN sh scripts/minify-static.sh static /static-min

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# ca-certificates is version-pinned like the bases (verified
# in the Alpine v3.25 main repo 2026-12-19): an unpinned apk
# add would silently pick up whatever the repo serves at
# rebuild time. Alpine keeps only the newest build in a
# branch repo, so when this pin ages out the build fails
# loudly instead — bump it deliberately then.
RUN apk add --no-cache ca-certificates=20261020-r0 \
 && adduser -D -H -u 10001 drivestash \
 && mkdir -p /data/credentials /data/tmp-uploads \
 && chown -R drivestash:drivestash /data
# The binary and static/ are root-owned and read-only for
# the service user: a compromised panel process must not be
# able to rewrite its own binary or assets for persistence.
# The only writable tree is /data above (config,
# credentials, upload staging); the app never writes under
# /app. COPY without --chown lands as root:root; the chown
# below pins that explicitly instead of relying on it.
COPY --from=build /drivestash /usr/local/bin/drivestash
COPY --from=minify /static-min /app/static
# COPY preserves build-context modes: a repo checked out under a
# restrictive umask (660/770) would leave static/ unreadable by the
# drivestash user and the panel would 500 on every asset. Normalize
# permissions explicitly so the image works regardless of the
# builder's umask: everything world-readable, directories and the
# binary executable, and nothing writable by anyone (a-w after
# a+rX, so a source file that arrived writable loses the bit).
RUN chown -R root:root /app /usr/local/bin/drivestash \
 && chmod -R a+rX,a-w /app \
 && chmod 755 /usr/local/bin/drivestash
USER drivestash
WORKDIR /app
ENV BASE_DIR=/app \
    CONFIG_PATH=/data/oauth_config.json \
    CREDENTIALS_DIR=/data/credentials \
    UPLOAD_TMP_DIR=/data/tmp-uploads \
    BIND_ADDR=0.0.0.0 \
    PORT=3098
VOLUME ["/data"]
EXPOSE 3098
# The healthcheck follows $PORT and $BIND_ADDR so overriding either at
# run time does not leave the container permanently "unhealthy". It
# canonicalizes both like the app (config.canonicalPort /
# canonicalBindAddr): surrounding whitespace and U+FEFF trimmed —
# ASCII plus the Unicode spaces Go's strings.TrimSpace strips
# (U+0085, U+00A0, U+1680, U+2000-U+200A, U+2028, U+2029, U+202F,
# U+205F, U+3000) and U+FEFF (config.TrimIdentifier), stripped
# below as UTF-8 byte sequences via printf octal escapes, so
# PORT="<NBSP>3098<U+2003>" or a BOM-padded PORT probes 3098 just
# like the app serves it, and a FEFF-only value means the default.
# PORT: empty/whitespace-only means the 3098 default, leading zeros
# and a leading "+" accepted, anything else or a value outside
# 1-65535 is invalid and fails the check instead of probing a
# nonsense URL. BIND_ADDR: empty means the app default 127.0.0.1,
# brackets around an IPv6 literal are unwrapped, and every wildcard
# spelling the app canonicalizes (net.ParseIP) probes loopback,
# since connecting to a wildcard address is not portable: 0.0.0.0
# and the IPv4-mapped zero forms (::ffff:0.0.0.0,
# 0:0:0:0:0:ffff:0:0 — canonical 0.0.0.0) probe 127.0.0.1, and
# every all-zero IPv6 spelling (::, 0::0, 0000::, the full
# 0:0:...:0 form, a dotted 0.0.0.0 tail — canonical ::) probes
# [::1]. The shell below parses the groups itself (all-zero
# groups, one :: compression, an ffff group only in the mapped
# position) so a real address that merely contains zeros or an
# ffff group elsewhere (0.0.0.1, ::1, 1::, ffff::, ::ffff,
# ::ffff:127.0.0.1) is still probed as bound, like any specific
# IPv6 (zone ID %-encoded for the URL) or IPv4/hostname, and
# values the app would reject (bad characters, a pasted host:port)
# fail the check. The TCP connection goes to the bound address, but
# the Host header is always loopback: hostCheck only accepts loopback
# or the app domain, so probing a specific BIND_ADDR (192.168.x.x, a
# hostname, a specific IPv6) with its own Host would 403 and report
# permanently unhealthy. Proxy variables are unset and wget proxying
# is disabled (-Y off) so an egress http_proxy in the container
# environment cannot route this local probe through a proxy.
# /api/health answers unauthenticated callers with a minimal
# {"status":"ok"} body.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD-SHELL unset http_proxy https_proxy ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY NO_PROXY; \
    us=$(printf '\302\205 \302\240 \341\232\200 \342\200\200 \342\200\201 \342\200\202 \342\200\203 \342\200\204 \342\200\205 \342\200\206 \342\200\207 \342\200\210 \342\200\211 \342\200\212 \342\200\250 \342\200\251 \342\200\257 \342\201\237 \343\200\200 \357\273\277'); \
    trim_ws() { t=$1; while :; do q=$t; \
      t=${t#"${t%%[![:space:]]*}"}; t=${t%"${t##*[![:space:]]}"}; \
      for u in $us; do \
        case "$t" in "$u"*) t=${t#"$u"};; esac; \
        case "$t" in *"$u") t=${t%"$u"};; esac; \
      done; \
      if [ "$t" = "$q" ]; then break; fi; done; }; \
    trim_ws "${PORT-}"; p=$t; \
    if [ -z "$p" ]; then p=3098; fi; p=${p#+}; \
    case "$p" in ''|*[!0-9]*) exit 1;; esac; \
    while [ "${#p}" -gt 1 ] && [ "${p#0}" != "$p" ]; do p=${p#0}; done; \
    if [ "${#p}" -gt 5 ] || [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then exit 1; fi; \
    trim_ws "${BIND_ADDR-}"; b=$t; \
    if [ -z "$b" ]; then b=127.0.0.1; fi; \
    case "$b" in \[*\]) b=${b#\[}; b=${b%\]};; esac; \
    case "$b" in ''|*[!A-Za-z0-9.:%_-]*) exit 1;; esac; \
    case "$b" in *%*) case "$b" in *:*) ;; *) exit 1;; esac;; esac; \
    case "$b" in *:*:*) ;; *:*) exit 1;; esac; \
    wild=''; \
    case "$b" in \
      0.0.0.0) wild=127.0.0.1;; \
      *%*) ;; \
      *:*) w=$b; \
        case "$w" in \
          *.*) case "$w" in *:0.0.0.0) w=${w%:0.0.0.0}:0:0;; *) w='';; esac;; \
        esac; \
        case "$w" in *:::*|*::*::*) w='';; esac; \
        case "$w" in :[!:]*) w='';; esac; \
        case "$w" in *[!:]:) w='';; esac; \
        if [ -n "$w" ]; then \
          rest=$w:; nz=0; comp=0; fc=0; fpos=0; fafter=0; bad=0; \
          while [ -n "$rest" ]; do \
            g=${rest%%:*}; rest=${rest#*:}; \
            if [ -z "$g" ]; then comp=1; \
            else nz=$((nz+1)); \
              case "$g" in \
                [Ff][Ff][Ff][Ff]) fc=$((fc+1)); fpos=$nz; fafter=$comp;; \
                ?????*|*[!0]*) bad=1;; \
              esac; \
            fi; \
          done; \
          case "$w" in *::*) ;; *) if [ "$nz" -ne 8 ]; then bad=1; fi;; esac; \
          if [ "$comp" -eq 1 ] && [ "$nz" -gt 7 ]; then bad=1; fi; \
          if [ "$fc" -eq 1 ]; then \
            if [ "$fafter" -eq 1 ]; then \
              if [ $((nz-fpos)) -ne 2 ]; then bad=1; fi; \
            elif [ "$fpos" -ne 6 ]; then bad=1; fi; \
            if [ "$bad" -eq 0 ]; then wild=127.0.0.1; fi; \
          elif [ "$fc" -eq 0 ] && [ "$bad" -eq 0 ]; then wild='[::1]'; fi; \
        fi;; \
    esac; \
    case "$b" in \
      *:*) if [ -n "$wild" ]; then h=$wild; \
        else case "$b" in *%25*) b=${b%%\%25*}%${b#*%25};; esac; \
          case "$b" in *%*) b=${b%%\%*}%25${b#*%};; esac; \
          h="[$b]"; fi;; \
      *) if [ -n "$wild" ]; then h=$wild; else h=$b; fi;; \
    esac; \
    exec wget -Y off -qO- --header="Host: 127.0.0.1:$p" "http://$h:$p/api/health"
ENTRYPOINT ["/usr/local/bin/drivestash"]
