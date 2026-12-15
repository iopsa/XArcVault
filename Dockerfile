# syntax=docker/dockerfile:1
# Base images are pinned to exact patch releases so a rebuild cannot
# silently pick up a different toolchain or userland. Bump deliberately.
FROM golang:1.26.0-alpine3.21 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X xarchive/internal/app.Version=${VERSION}" \
    -o /xarchive .

FROM alpine:3.21.3
RUN apk add --no-cache ca-certificates \
 && adduser -D -H -u 10001 xarchive \
 && mkdir -p /data/credentials \
 && chown -R xarchive:xarchive /data
COPY --from=build /xarchive /usr/local/bin/xarchive
COPY static /app/static
USER xarchive
WORKDIR /app
ENV BASE_DIR=/app \
    CONFIG_PATH=/data/oauth_config.json \
    CREDENTIALS_DIR=/data/credentials \
    BIND_ADDR=0.0.0.0 \
    PORT=3098
VOLUME ["/data"]
EXPOSE 3098
# The healthcheck follows $PORT so overriding the port at run time does
# not leave the container permanently "unhealthy". /api/health answers
# unauthenticated callers with a minimal {"status":"ok"} body.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD-SHELL wget -qO- "http://127.0.0.1:${PORT:-3098}/api/health" || exit 1
ENTRYPOINT ["/usr/local/bin/xarchive"]
