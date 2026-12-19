FROM docker.io/oci-dockerhub-remote/library/golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build

ARG SEMVER=dev

ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOTOOLCHAIN=local \
    GOPROXY=https://docker.io/repository/go-infra4-virtual

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN go build -trimpath -buildvcs=false -ldflags="-s -w -X 'main.version=${SEMVER}'" -o /out/georoute .

FROM scratch

ARG GIT_SHA=dev
ARG SEMVER=dev
ARG RFC3339_TIMESTAMP=1970-01-01T00:00:00Z

LABEL org.opencontainers.image.title="georoute" \
      org.opencontainers.image.description="Country prefix feed aggregator and BGP/nftables/GoBGP target renderer" \
      org.opencontainers.image.source="https://github.com/ioplane/georoute" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.version="${SEMVER}" \
      org.opencontainers.image.created="${RFC3339_TIMESTAMP}"

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/georoute /georoute

USER 65532:65532

ENTRYPOINT ["/georoute"]
