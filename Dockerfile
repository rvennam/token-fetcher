FROM golang:1.22 AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY main.go .
RUN CGO_ENABLED=0 go build -o token-fetcher .

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /app/token-fetcher /token-fetcher
ENTRYPOINT ["/token-fetcher"]
