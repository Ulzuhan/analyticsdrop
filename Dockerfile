# ==============================================================================
# Build Stage
# ==============================================================================
FROM golang:1.27-alpine AS builder

WORKDIR /build

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build \
    -ldflags="-s -w -extldflags '-static'" \
    -trimpath \
    -o /build/bin/analyticsdrop ./cmd/analyticsdrop

# ==============================================================================
# Production Runtime Stage (Hardened, Non-Root, Minimal)
# ==============================================================================
FROM alpine:3.21

RUN addgroup -g 10001 -S analyticsdrop && \
    adduser -u 10001 -S analyticsdrop -G analyticsdrop && \
    mkdir -p /data && \
    chown -R analyticsdrop:analyticsdrop /data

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
