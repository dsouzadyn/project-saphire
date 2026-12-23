# Project Sapphire: Enterprise MCP Security & DLP Gateway
## Architectural Specification (Domain-Driven Design)

### 1. System Mission & Invariants

Project Sapphire is an enterprise-grade inline reverse proxy for the Model Context Protocol (MCP). It intercepts JSON-RPC 2.0 traffic between AI agents (Claude Code, Cursor, LangChain agents, custom LLM orchestrators) and MCP servers (PostgreSQL, GitHub, Slack, local file systems, internal APIs).

#### Core Invariants
1. **Zero Data Retention:** Payloads are inspected and sanitized strictly in-memory. No raw customer prompts, database query results, or tool payloads are persisted to disk or external databases.
2. **Fail-Closed Default:** If a DLP engine or policy evaluator encounters an unrecoverable error during inspection, the request/response is blocked with a structured JSON-RPC error.
3. **Sub-Millisecond Overhead:** Scanner pipelines utilize zero-copy byte inspection, compiled Aho-Corasick string matching, and pooled buffers (`sync.Pool`) to keep proxy latency under 1ms for typical payloads (<64KB).
4. **Deterministic Auditing:** Every tool call and DLP detection produces an immutable, structured audit entry with hashed agent identifiers, tool signatures, and redacted findings.

---

### 2. Strategic Design: Bounded Contexts

Project Sapphire is partitioned into five distinct Bounded Contexts:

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
|  |       DLP Context      |                             |   Audit & Telemetry   |  |
|  |  (Secrets/PII/Masking) |---------------------------->|      Context      |     |
|  +------------------------+                             |  (SIEM/JSONL Sink)|     |
|                                                         +-------------------+     |
+-----------------------------------------------------------------------------------+
```

#### Context 1: MCP Protocol Context
* **Responsibility:** Ingests raw byte streams (Stdio, SSE, WebSocket), validates JSON-RPC 2.0 framing, parses MCP-specific methods (`tools/call`, `tools/list`, `resources/read`), and re-serializes sanitized payloads.
* **Key Types:** `JSONRPCMessage`, `ToolCallRequest`, `ToolCallResult`, `ResourceContent`.

#### Context 2: Policy & Access Control Context
* **Responsibility:** Enforces enterprise authorization rules. Determines whether a given agent identity has permission to invoke a specific tool or access a specific resource URI with given argument constraints.
* **Key Types:** `PolicySet`, `Rule`, `Subject`, `Decision` (`Allow`, `Deny`, `RequireApproval`, `Sanitize`).

#### Context 3: Session & Loop Detection Context
* **Responsibility:** Tracks stateful execution across an agent's multi-turn session. Detects infinite recursion loops (e.g. repeated failed tool calls), tracks estimated token consumption, and trips circuit breakers when thresholds are exceeded.
* **Key Types:** `Session` (Aggregate Root), `CallSignature`, `LoopDetector`, `TokenBudget`.

#### Context 4: Data Loss Prevention (DLP) Context
* **Responsibility:** Scans inbound tool arguments (detecting prompt injection, SQL injection patterns, path traversal) and outbound tool execution results (detecting AWS/GCP keys, JWTs, private SSH keys, credit cards, PII/SSNs). Masks sensitive strings in-place.
* **Key Types:** `DLPScanner`, `Pattern`, `Finding`, `Severity`, `Redactor`.

#### Context 5: Audit & Compliance Context
* **Responsibility:** Formats tamper-proof structured audit records emitted by the gateway pipeline and pipes them to enterprise sinks (Standard Output, Syslog, Splunk, Datadog, AWS CloudWatch).
* **Key Types:** `AuditRecord`, `AuditSink` (Port).

---

### 3. Tactical Domain Model (DDD Structure)

```
internal/
├── domain/
│   ├── mcp/
│   │   ├── message.go          # JSON-RPC 2.0 value objects & MCP message types
│   │   ├── tool.go             # ToolCall and ToolResult domain abstractions
│   │   └── error.go            # Domain-specific MCP protocol errors
│   ├── dlp/
│   │   ├── pattern.go          # Value object: Detection patterns, categories, severity
│   │   ├── finding.go          # Value object: Found secret/PII, span offset, confidence
│   │   ├── redactor.go         # Domain service: Masking strategies (hash, token, mask)
│   │   └── scanner.go          # Port: Interface for DLP inspection engines
│   ├── policy/
│   │   ├── policy.go           # Aggregate Root: PolicySet and Rules
│   │   ├── subject.go          # Value object: Agent identity, caller claims, roles
│   │   ├── decision.go         # Value object: Allow, Deny, Sanitize with violations
│   │   └── evaluator.go        # Domain service: Policy evaluation contract
│   ├── session/
│   │   ├── session.go          # Aggregate Root: Agent session tracking
│   │   ├── loop.go             # Entity: Sliding window call signature tracker
│   │   └── budget.go           # Value object: Token and cost budget counters
│   └── audit/
│       ├── record.go           # Entity: Immutable audit event
│       └── sink.go             # Port: Audit destination interface
```

---

### 4. Application Layer: The Interception Pipeline

The Application Layer exposes a single orchestrator: `GatewayService`.

```
Inbound Stream (Client -> Server)
  1. MCP Unmarshal -> JSONRPCMessage
  2. Session Tracker -> Register call, check loop/recursion circuit breaker
  3. Policy Evaluator -> Authorize agent role for tool/resource
  4. Inbound DLP -> Inspect arguments for forbidden inputs / injection
  5. Forward to Upstream Server

Outbound Stream (Server -> Client)
  1. Upstream Response -> JSONRPCMessage
  2. Outbound DLP -> In-place redaction of secrets/PII in tool results/resources
  3. Session Tracker -> Update token usage estimation
  4. Audit Sink -> Asynchronously record trace
  5. Forward Sanitized Response to Client
```

---

### 5. Infrastructure Layer (Adapters)

1. **Transports:**
   * `stdio.ServerProxy`: Spawns upstream MCP server as a subprocess, wires `os.Stdin`/`os.Stdout` via buffered duplex channels with clean EOF closure.
   * `http.Server`: High-performance HTTP/SSE reverse proxy daemon (`sapphire serve --listen :8080 --upstream http://...`). Intercepts `GET /sse` streams, rewrites session endpoint declarations, and inspects inbound `POST /message` calls. Includes `/healthz` liveness/readiness probes.
2. **DLP Scanners:**
   * High-speed compiled regex bank + Shannon entropy estimator (for raw secrets with no fixed prefix).
   * In-place byte replacement masking (avoids string re-allocations).
3. **Audit Sinks:**
   * High-throughput JSON-lines logger (`JSONLineSink`) with microsecond latency metrics and zero-leak payload masking.
4. **Deployment Models:**
   * **Local Sidecar / CLI:** Inline stdio subprocess wrapper for Claude Desktop / Cursor.
   * **Centralized Cluster Gateway:** Multi-replica Kubernetes Deployment & Service with distroless nonroot container.
