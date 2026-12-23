# Security Policy

Project Sapphire is security-critical enterprise software designed to intercept and sanitize Model Context Protocol (MCP) interactions. We take vulnerabilities and bypasses seriously.

## Supported Versions

Only the latest minor release receives active security patches.

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

If you discover a potential security vulnerability in Project Sapphire—including DLP rule bypasses, secret leakage, loop breaker evasion, or privilege escalation:

1. **Do NOT open a public GitHub issue.**
2. Send an encrypted or direct email to **dsouzadyn@gmail.com**.
3. Include:
   - Type of issue (e.g. DLP bypass, prompt injection unhandled, memory leak, panic condition).
   - Detailed proof-of-concept (PoC) payload with instructions to reproduce.
   - Impact assessment on downstream MCP servers or LLM agent sessions.

### Our Commitment
* We will acknowledge receipt of your vulnerability report within **48 hours**.
* We will provide a status update on triage and reproduction within **5 business days**.
* Once resolved, we will credit you in the release advisory (unless you prefer anonymity).
