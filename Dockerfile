# syntax=docker/dockerfile:1
ARG GOLANG_VERSION=1.27.1
ARG ALPINE_VERSION=3.23

# The quasar image is one statically linked binary. Go cross-compiles on the
# build platform, so a multi-arch build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:${GOLANG_VERSION}-alpine${ALPINE_VERSION} AS builder

ARG TARGETOS TARGETARCH

RUN apk --no-cache add ca-certificates git

WORKDIR /src
COPY go.mod go.sum ./

# Modules resolve through the public proxy, whose copies go.sum pins. The
# namespaces it cannot serve fall through to a direct fetch, authenticated by the
# GIT_AUTH_TOKEN secret the build fabric supplies; without the secret the fetch
# is anonymous and a private module fails the build instead of changing it.
ENV GOPROXY=https://proxy.golang.org,direct \
    GONOSUMDB=github.com/hanzoai/*,github.com/zooai/*,github.com/luxfi/*
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=secret,id=GIT_AUTH_TOKEN \
    if [ -s /run/secrets/GIT_AUTH_TOKEN ]; then \
      export GIT_CONFIG_COUNT=1 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/GIT_AUTH_TOKEN)@github.com/.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/"; \
    fi; \
    go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=secret,id=GIT_AUTH_TOKEN \
    if [ -s /run/secrets/GIT_AUTH_TOKEN ]; then \
      export GIT_CONFIG_COUNT=1 \
             GIT_CONFIG_KEY_0="url.https://x-access-token:$(cat /run/secrets/GIT_AUTH_TOKEN)@github.com/.insteadOf" \
             GIT_CONFIG_VALUE_0="https://github.com/"; \
    fi; \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
      go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/quasar ./cmd/quasar

# The binary reads the trust bundle and nothing else from the image; the
# account is the uid the kernel enforces, named only so a tool can print it.
FROM scratch

LABEL org.opencontainers.image.source="https://github.com/hanzoai/ha" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/quasar /quasar

# Client, peer (ZAP over ML-KEM-1024), and admin (/healthz, /readyz, /mntr).
EXPOSE 9181 9234 8080
USER 65532:65532
ENTRYPOINT ["/quasar"]
