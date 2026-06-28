# --- build stage ---
FROM golang:1.26-alpine AS build
WORKDIR /src
# Cache modules first.
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Static binary; static UI is embedded via go:embed so no extra assets needed.
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /sinkhole ./cmd/sinkhole

# --- runtime stage ---
FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 sinkhole
WORKDIR /app
COPY --from=build /sinkhole /usr/local/bin/sinkhole
COPY config.yaml /app/config.yaml
# Persisted data: SQLite log + downloaded blocklists.
VOLUME ["/data"]
USER sinkhole
EXPOSE 53/udp 53/tcp 8080/tcp
ENTRYPOINT ["sinkhole", "-config", "/app/config.yaml", "-lists-dir", "/data/lists"]
