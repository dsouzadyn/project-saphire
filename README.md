<div align="center">

# Sapphire 🛡️
**Enterprise Security & Data Loss Prevention (DLP) Gateway for the Model Context Protocol (MCP)**

[![Go CI](https://github.com/dsouzadyn/project-saphire/actions/workflows/ci.yaml/badge.svg)](https://github.com/dsouzadyn/project-saphire/actions)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Latency](https://img.shields.io/badge/DLP_Overhead-~14%CE%BCs-brightgreen.svg)](#benchmarks)
[![Zero Data Retention](https://img.shields.io/badge/Privacy-Zero_Data_Retention-success.svg)](#core-security-invariants)
[![Website](https://img.shields.io/badge/Web-runsapphire.com-1D4ED8.svg)](https://runsapphire.com)

<br />

![Sapphire MCP Security & DLP Gateway Demo](docs/demo.gif)

*Reproduce this demo locally in 5 seconds: `./scripts/demo.sh`*

</div>

---

### Why Sapphire?

As teams connect AI coding agents (Claude Desktop, Claude Code, Cursor, LangChain, custom orchestrators) to internal databases, GitHub repos, and APIs via the **Model Context Protocol (MCP)**, two immediate risks block InfoSec approval:

1. **Outbound Secret & PII Exfiltration:** An agent queries an internal database or log server and retrieves production AWS keys, Slack/GitHub tokens, or customer PII, sending them straight into third-party LLM context windows.
2. **Inbound Prompt & Command Injection:** Untrusted inputs cause an agent to invoke destructive tool calls (`DROP TABLE`, `rm -rf`, path traversal, or recursive tool loops).

**Sapphire** is an inline, sub-millisecond reverse proxy that intercepts MCP JSON-RPC 2.0 traffic over `stdio` or `HTTP/SSE`. It sanitizes sensitive data in-memory, blocks injections and unauthorized tool calls, breaks recursive agent loops, and emits structured or SHA-256 hash-chained audit trails.

---

### Core Security Invariants

* **Zero Data Retention:** Payloads are inspected and sanitized strictly in-memory. Matched secrets (`MatchedText`) are never serialized to audit logs or written to disk.
* **Sub-Millisecond Latency:** Pre-compiled regular expression scanning and single-pass byte-span redaction add ~8–14 µs on typical JSON-RPC payloads.
* **Fail-Closed Default:** Scanner errors block requests with a standardized JSON-RPC error instead of leaking uninspected payloads.
* **Safe Identity Defaults:** In HTTP/SSE mode, `X-Agent-ID` / `X-Agent-Roles` headers are ignored unless `--trust-headers` is explicitly enabled behind an authenticating ingress or OIDC proxy.
* **Air-Gapped Cryptographic Licensing:** Offline Ed25519 signature verification allows deployment in private VPCs with zero phone-home requirement.

---

### Architecture (Domain-Driven Design)

```
+-----------------------------------------------------------------------------------+
|                                  Sapphire Gateway                                 |
|                                                                                   |
|  +------------------------+   +------------------------+   +-------------------+  |
|  |     MCP Protocol       |   |    Policy & Access     |   |   Session & Loop  |  |
|  |       Context          |-->|        Context         |-->|      Context      |  |
|  |  (JSON-RPC Framing)    |   |    (RBAC/ABAC/Tools)   |   |  (Recursion/Cost) |  |
|  +------------------------+   +------------------------+   +-------------------+  |
|               |                            |                         |            |
|               v                            v                         v            |
|  +------------------------+                             +-------------------+     |
|  |       DLP Context      |                             |   Audit & SIEM    |     |
|  |  (Secrets/PII/Masking) |---------------------------->|      Context      |     |
|  +------------------------+                             | (JSONL/Hash/SIEM) |     |
|                                                         +-------------------+     |
+-----------------------------------------------------------------------------------+
```

---

### Quickstart (3 Minutes)

#### 1. Local Sidecar (Claude Desktop & Cursor)
Wrap any local `stdio` MCP server invocation with `sapphire`:

In `~/Library/Application Support/Claude/claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "postgres": {
      "command": "/usr/local/bin/sapphire",
      "args": [
        "--config", "/etc/sapphire/sapphire.yaml",
        "--roles", "engineer",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/prod"
      ]
    }
  }
}
```

#### 2. Centralized Kubernetes / Docker Cluster Gateway
Run Sapphire as an HTTP/SSE reverse proxy in front of remote MCP servers:

```bash
docker run -p 8080:8080 \
  -v $(pwd)/configs/sapphire.yaml:/app/configs/sapphire.yaml:ro \
  sapphire:latest serve --listen :8080 --upstream http://internal-mcp:9090
```

Pass `--trust-headers` only when running behind an authenticating ingress/proxy (Envoy, Nginx, OIDC gateway) that injects verified `X-Agent-ID` and `X-Agent-Roles` headers.

#### 3. Verify Tamper-Proof Audit Logs
When `audit.tamper_proof: true` is enabled, verify any JSONL audit log offline:

```bash
sapphire verify-audit /var/log/sapphire-audit.jsonl
# OK: verified 142 tamper-proof audit records
```

---

### Built-in DLP & Injection Detection Rules

| Rule ID | Category | Detects | Action |
| :--- | :--- | :--- | :--- |
| `SEC-001`, `SEC-004` | **Cloud Secrets** | AWS Access Key IDs (`AKIA...`, `ASIA...`, `AROA...`), `aws_secret_access_key` assignments | Masked to `[REDACTED_CLOUD_SECRET]` |
| `SEC-002`, `SEC-005`, `SEC-006` | **API Keys & Tokens** | GitHub PATs (`ghp_...`), Slack tokens (`xoxb-...`), HTTP `Bearer` tokens | Masked to `[REDACTED_API_KEY]` |
| `SEC-003` | **Private Keys** | RSA, OpenSSH, EC, DSA, PGP private key headers | Masked to `[REDACTED_PRIVATE_KEY]` |
| `PII-001`, `PII-002` | **PII** | US Social Security Numbers (`SSN`), Email addresses (toggleable via `dlp.disabled_rules`) | Masked to `[REDACTED_PII]` |
| `NET-001` | **Internal Infra** | RFC1918 Private IPs (`10.x`, `192.168.x`, `172.16-31.x`) | Masked to `[REDACTED_INTERNAL_CREDENTIAL]` |
| `INJ-001`, `INJ-002`, `INJ-003` | **Inbound Injections** | Prompt injection overrides, shell command chaining, path traversal (`../../`) | **Blocked** with JSON-RPC error `-32002` |

---

### Benchmarks

Measured with Go's standard benchmark harness on Apple M4 (`go test -bench=. -benchmem ./internal/infrastructure/dlp`):

| Benchmark | Latency | Allocations |
| :--- | :---: | :---: |
| `BenchmarkRegexScannerInbound` (JSON-RPC `tools/call`) | **~8.2 µs/op** | 1 alloc/op (448 B/op) |
| `BenchmarkRegexScannerOutboundWithRedaction` (secret + private IP redaction) | **~13.9 µs/op** | 19 allocs/op (1338 B/op) |

Reproduce locally:
```bash
go test -bench=. -benchmem ./internal/infrastructure/dlp
```

---

### Community vs Team/Pro vs Enterprise

| Feature | Community (Open-Source) | Team / Pro | Enterprise |
| :--- | :---: | :---: | :---: |
| Stdio Subprocess Proxy (Claude / Cursor) | ✅ | ✅ | ✅ |
| Built-in DLP & Injection Scanner + Rule Toggles | ✅ | ✅ | ✅ |
| RBAC Tool Access Control & Loop Breaker | ✅ | ✅ | ✅ |
| Local JSON-Lines Audit Trails | ✅ | ✅ | ✅ |
| **HTTP/SSE Cluster Reverse Proxy** | Evaluation (5 concurrent SSE sessions) | **Unlimited** | **Unlimited** |
| **Custom YAML Regex DLP Rules (`custom_dlp`)** | ❌ | **✅** | **✅** |
| **Remote SIEM Export (Datadog / Splunk)** | ❌ | **✅ Batched Async** | **✅ Batched Async** |
| **SHA-256 Hash-Chained Audit Logs + `verify-audit`** | ❌ | ❌ | **✅ Tamper-Evident** |
| **Air-Gapped Ed25519 Offline License** | ❌ | **✅** | **✅** |
| **Commercial Support & SLA** | Community | Email Support | **Dedicated SLA** |

---

### Configuration (`sapphire.yaml`)

```yaml
version: "1.0"

policy:
  default_effect: "ALLOW"
  strict_mode: false
  global_max_argument_bytes: 1048576 # 1MB limit

  tools:
    execute_sql:
      allowed_roles: ["dba", "senior-engineer"]
      denied_roles: ["contractor", "guest"]
      require_sanitize: true
      forbidden_arguments:
        - "DROP TABLE"
        - "TRUNCATE"

dlp:
  # Optional: disable specific built-in rules (e.g., if emails are needed in agent responses)
  disabled_rules: []
  # Pro / Enterprise: add custom inbound or outbound regex rules
  # custom_rules:
  #   - id: "CUST-001"
  #     name: "Internal Account ID"
  #     direction: "OUTBOUND"
  #     category: "PII"
  #     severity: "HIGH"
  #     pattern: "\\bACCT-[0-9]{8}\\b"

session:
  max_calls_per_session: 1000
  max_tokens_per_session: 250000
  loop_window: 10s
  loop_max_repetition: 4

audit:
  output_path: "stderr"
  # Enterprise: SHA-256 hash-chained tamper-evident audit logs (verify with `sapphire verify-audit`)
  tamper_proof: false
  # Pro / Enterprise SIEM Intake
  # webhook:
  #   endpoint: "https://http-intake.logs.datadoghq.com/api/v2/logs"
  #   headers:
  #     "DD-API-KEY": "your-datadog-key"
  #   batch_size: 50
  #   flush_interval: 250ms
```

---

### Building & Testing

```bash
# Build binaries (sapphire, sapphire-keygen)
make build

# Run all unit and integration tests with race detector
make test

# Run DLP benchmarks
go test -bench=. -benchmem ./internal/infrastructure/dlp

# Build minimal distroless Docker image
make docker-build
```

---

### License

Project Sapphire core is licensed under the Apache 2.0 License. Commercial Pro and Enterprise features are subject to commercial licensing.
