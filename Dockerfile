# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /xarchive .

FROM alpine:3.21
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
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3098/api/health || exit 1
ENTRYPOINT ["/usr/local/bin/xarchive"]
