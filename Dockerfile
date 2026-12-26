# syntax=docker/dockerfile:1
# safeLLMMemoryDatabase — Sıfır üçüncü parti bağımlılıklı, statik, shell'siz (FROM scratch) Zero-Egress Go Hafıza Servisi

FROM golang:1.23-bookworm AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/memoryd ./cmd/memoryd

# Minimal final image: shell (/bin/sh), curl, wget veya OS kütüphanesi YOKTUR.
FROM scratch
COPY --from=builder /out/memoryd /memoryd

USER 65532:65532
ENTRYPOINT ["/memoryd"]
