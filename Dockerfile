# syntax=docker/dockerfile:1
#
# Bastion container image: one static binary on a distroless base, running
# as an unprivileged user. Base images are pinned by digest; Dependabot
# proposes updates.
#
#   docker build --build-arg VERSION=$(git describe --tags --always) -t bastion .

FROM golang:1.27.5-alpine3.25@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
WORKDIR /src
# Bastion has no third-party dependencies: go.mod is the whole module graph.
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/bastion ./cmd/bastion \
 && mkdir -m 0700 /out/data

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
LABEL org.opencontainers.image.title="Bastion" \
      org.opencontainers.image.description="Raft-replicated, encrypted key-value store with a fault-injection demo" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /out/bastion /bastion
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
# 7000: mutual-TLS peer traffic. 8443: HTTPS API and dashboard.
EXPOSE 7000 8443
# Probes https://localhost:8443/readyz, trusting $BASTION_CA_FILE.
HEALTHCHECK --interval=10s --timeout=4s --start-period=30s --retries=3 CMD ["/bastion", "healthcheck"]
ENTRYPOINT ["/bastion"]
CMD ["server"]
