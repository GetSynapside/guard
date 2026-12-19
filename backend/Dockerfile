FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/guard-server ./cmd/server && mkdir -p /out/geoip

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/guard-server /usr/local/bin/guard-server
COPY --from=builder --chown=65532:65532 /out/geoip /var/lib/guard/geoip
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/guard-server"]
