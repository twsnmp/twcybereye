# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder

ARG VERSION=v0.1.0
ARG COMMIT=none

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/twcybereye ./cmd/twcybereye

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/twcybereye /twcybereye

USER nonroot:nonroot

EXPOSE 8443 2222 3389 2323

ENTRYPOINT ["/twcybereye"]
