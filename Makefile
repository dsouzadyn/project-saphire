BIN_DIR := bin
SAPPHIRE_BIN := $(BIN_DIR)/sapphire
KEYGEN_BIN := $(BIN_DIR)/sapphire-keygen

.PHONY: all build test clean docker-build fmt vet lint

all: test build

build:
	@mkdir -p $(BIN_DIR)
	@echo "==> Building sapphire..."
	@go build -trimpath -o $(SAPPHIRE_BIN) cmd/sapphire/main.go
	@echo "==> Building sapphire-keygen..."
	@go build -trimpath -o $(KEYGEN_BIN) cmd/sapphire-keygen/main.go
	@echo "==> Done. Binaries in $(BIN_DIR)/"

test:
	@echo "==> Running tests..."
	@go test -v -race ./...

fmt:
	@echo "==> Formatting code..."
	@go fmt ./...

vet:
	@echo "==> Running go vet..."
	@go vet ./...

docker-build:
	@echo "==> Building Docker image sapphire:latest..."
	@docker build -t sapphire:latest .

clean:
	@echo "==> Cleaning artifacts..."
	@rm -rf $(BIN_DIR) *.log *.jsonl
