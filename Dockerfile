# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
ARG VERSION=dev
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X github.com/nahom-d54/tg-s3/internal/version.Version=${VERSION}" \
      -o /out/tg-s3-server ./cmd/server && \
    CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X github.com/nahom-d54/tg-s3/internal/version.Version=${VERSION}" \
      -o /out/tg-s3-worker ./cmd/worker && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tg-s3-migrate ./cmd/migrate && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tg-s3-keygen ./cmd/keygen && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tg-s3-manifest-export ./cmd/manifest-export

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S -g 10001 tg-s3 && \
    adduser -S -D -H -u 10001 -G tg-s3 tg-s3 && \
    mkdir -p /data/staging /data/objects && \
    chown -R tg-s3:tg-s3 /data
COPY --from=build /out/ /usr/local/bin/
USER tg-s3
WORKDIR /data
EXPOSE 9000 9001
CMD ["/usr/local/bin/tg-s3-server"]
