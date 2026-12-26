# syntax=docker/dockerfile:1

FROM docker.io/library/golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build

ARG SEMVER=dev

ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOTOOLCHAIN=local

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN mkdir -p /out/state /out/tmp \
    && go build -trimpath -buildvcs=false -ldflags="-s -w -X 'main.version=${SEMVER}'" -o /out/georoute ./cmd/georoute

FROM scratch

ARG GIT_SHA=dev
ARG SEMVER=dev
ARG RFC3339_TIMESTAMP=1970-01-01T00:00:00Z

LABEL org.opencontainers.image.title="georoute" \
      org.opencontainers.image.description="Country prefix feed aggregator and FRR, nftables, GoBGP and IOS XE policy-routing controller" \
      org.opencontainers.image.url="https://github.com/ioplane/georoute" \
      org.opencontainers.image.source="https://github.com/ioplane/georoute" \
      org.opencontainers.image.vendor="ioplane" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.version="${SEMVER}" \
      org.opencontainers.image.created="${RFC3339_TIMESTAMP}" \
      org.opencontainers.image.base.name="scratch"

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=65532:65532 /out/state /var/lib/georoute
COPY --from=build --chown=65532:65532 /out/tmp /tmp
COPY --from=build /out/georoute /georoute

USER 65532:65532

ENTRYPOINT ["/georoute"]
