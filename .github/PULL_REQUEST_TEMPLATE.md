## Description
<!-- Provide a concise description of the change, motivation, and context. -->

## Domain & Architectural Boundary Checks
- [ ] **Domain Purity:** `internal/domain/...` has zero external dependencies outside the Go standard library.
- [ ] **Zero-Allocation Invariant:** No avoidable allocations or memory copying added to hot JSON-RPC proxy loops.
- [ ] **Fail-Closed Security:** Errors in inspection pipelines result in safe blocking rather than silent pass-through.
- [ ] **Deterministic Auditing:** All new security events emit structured audit records with masked sensitive values.

## Verification
- [ ] `make test` passes with zero race conditions (`go test -race ./...`).
- [ ] `make vet` passes with zero diagnostics.
- [ ] Smoke tested with live MCP traffic (stdio or HTTP/SSE).
<!-- Attach observed latency or smoke test output below -->
```
```
