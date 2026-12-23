# Contributing to Project Sapphire

Thank you for your interest in contributing to **Project Sapphire**! Sapphire is an enterprise-grade security gateway designed to protect autonomous AI agents and Model Context Protocol (MCP) ecosystems.

---

## 1. Architectural Philosophy (Domain-Driven Design)

Sapphire is strictly architected using **Domain-Driven Design (DDD)**:

* **`internal/domain/...`**: Contains pure business rules, entities, and value objects.
  * **Rule:** MUST have zero external dependencies outside the Go standard library.
* **`internal/application/...`**: Coordinates use cases (`pipeline.go`).
  * **Rule:** Orchestrates domain entities; does not implement direct OS or I/O calls.
* **`internal/infrastructure/...`**: Adapters, concrete implementations, and third-party integrations (regex engines, HTTP reverse proxy, YAML parser, SIEM sinks).

---

## 2. Engineering Invariants

Before submitting a Pull Request, ensure your code complies with our core performance and security invariants:

1. **Sub-Millisecond Overhead:** Avoid allocations in the hot path. Use pooled buffers (`sync.Pool`), zero-copy slice inspection, and pre-compiled regex engines.
2. **Fail-Closed Default:** If an inspection pipeline or scanner encounters an unrecoverable error, the traffic must be safely blocked. Never fail open on security checks.
3. **Zero Data Retention:** Never write sensitive customer payloads, prompt text, or unmasked database rows to disk or logs. Only emit redacted findings and structured telemetry.

---

## 3. Development Workflow

### Prerequisites
* Go 1.24 or higher
* Docker (optional, for container builds)

### Common Commands
```bash
# Build all binaries
make build

# Run full test suite with race condition detection
make test

# Format and vet source code
make fmt
make vet

# Build container image
make docker-build
```

---

## 4. Submitting a Pull Request

1. Fork the repository and create your branch from `main`:
   ```bash
   git checkout -b feat/your-feature-name
   ```
2. Commit using conventional commit format:
   * `feat: add Google Cloud service account key DLP rule`
   * `fix: prevent buffer overflow on large tool response`
   * `perf: eliminate string allocations in redactor`
3. Ensure all tests pass:
   ```bash
   go test -v -race ./...
   ```
4. Push your branch and open a Pull Request against `main`. Fill out all checklist items in the PR template.
