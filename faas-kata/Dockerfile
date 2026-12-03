FROM golang:1-alpine AS builder
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/activator ./faas-kata/cmd/activator

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/activator /usr/local/bin/activator
EXPOSE 8092
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/activator"]
