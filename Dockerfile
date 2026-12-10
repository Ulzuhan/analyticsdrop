# ==============================================================================
# Build Stage
# ==============================================================================
FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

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
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime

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
