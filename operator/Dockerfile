# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    export CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH && \
    go build -mod=readonly -trimpath -o /kaname-installation-operator ./cmd/kaname-installation-operator && \
    go build -mod=readonly -trimpath -o /kaname-launch ./cmd/kaname-launch

FROM gcr.io/distroless/static-debian12:nonroot
ARG KANAME_RELEASE_IMAGE
ARG KANAME_RELEASE_VERSION
ENV KANAME_RELEASE_IMAGE=$KANAME_RELEASE_IMAGE \
    KANAME_RELEASE_VERSION=$KANAME_RELEASE_VERSION
COPY --from=builder /kaname-installation-operator /kaname-installation-operator
COPY --from=builder /kaname-launch /kaname-launch
USER 65532:65532
ENTRYPOINT ["/kaname-installation-operator"]
