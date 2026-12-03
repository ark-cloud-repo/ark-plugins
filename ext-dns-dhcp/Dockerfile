FROM golang:1-alpine AS builder
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/syncer ./ext-dns-dhcp/cmd/syncer

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/syncer /usr/local/bin/syncer
EXPOSE 8091
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/syncer"]
