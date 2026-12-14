# ==============================================================================
# Build Stage
# ==============================================================================
FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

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
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS runtime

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
