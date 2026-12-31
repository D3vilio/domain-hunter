# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/domain-hunter ./cmd/domain-hunter

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -u 10001 appuser
USER appuser
COPY --from=builder /out/domain-hunter /usr/local/bin/domain-hunter
ENTRYPOINT ["domain-hunter"]
CMD ["bot"]
