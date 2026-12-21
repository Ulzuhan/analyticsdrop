# ==============================================================================
# Build Stage
# ==============================================================================
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

# The selected image is the compiler: never silently download another toolchain.
ENV GOTOOLCHAIN=local

WORKDIR /build

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
# The release in VERSION; the image action passes it, a local build says "dev".
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build \
    -ldflags="-s -w -X github.com/Ulzuhan/analyticsdrop/internal/buildinfo.Version=${VERSION}" \
    -trimpath \
    -o /build/bin/analyticsdrop ./cmd/analyticsdrop

# ==============================================================================
# Production Runtime Stage (Hardened, Non-Root, Minimal)
# ==============================================================================
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime

# Pick up security fixes published after the pinned base image digest.
RUN apk --no-cache upgrade

RUN addgroup -g 10001 -S analyticsdrop && \
    adduser -u 10001 -S analyticsdrop -G analyticsdrop && \
    mkdir -p /data && \
    chown -R analyticsdrop:analyticsdrop /data && \
    chmod 700 /data

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /build/bin/analyticsdrop /usr/local/bin/analyticsdrop

USER analyticsdrop:analyticsdrop

VOLUME ["/data"]

EXPOSE 3469

ENV ANALYTICSDROP_PORT=3469 \
    ANALYTICSDROP_HOST=0.0.0.0 \
    ANALYTICSDROP_DB_PATH=/data/analyticsdrop.db

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["wget", "--no-verbose", "--tries=1", "--spider", "http://127.0.0.1:3469/healthz"]

ENTRYPOINT ["/usr/local/bin/analyticsdrop"]
