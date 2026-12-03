FROM golang:1-alpine AS builder
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/jev-mcp ./ai-jev-mcp/cmd/jev-mcp

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/jev-mcp /usr/local/bin/jev-mcp
EXPOSE 8093
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/jev-mcp"]
