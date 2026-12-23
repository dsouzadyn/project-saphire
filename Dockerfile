# Build stage
FROM golang:1.27-alpine AS builder

WORKDIR /src

# Cache dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy source
COPY . .

# Build static binary
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /bin/sapphire cmd/sapphire/main.go

# Runtime stage
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=builder /bin/sapphire /app/sapphire
COPY configs/sapphire.yaml /app/configs/sapphire.yaml

EXPOSE 8080

USER 65532:65532

ENTRYPOINT ["/app/sapphire"]
CMD ["serve", "--listen", ":8080", "--config", "/app/configs/sapphire.yaml"]
