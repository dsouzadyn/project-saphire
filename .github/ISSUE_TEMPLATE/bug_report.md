---
name: Bug Report
about: Create a report to help us improve Project Sapphire
title: "[BUG] "
labels: bug
assignees: dsouzadyn
---

**Describe the Bug**
A clear and concise description of what happened.

**Transport Mode**
- [ ] Stdio proxy (e.g. Claude Desktop, Cursor, CLI)
- [ ] HTTP/SSE reverse proxy daemon (`sapphire serve`)

**Upstream MCP Server**
- Upstream command / image: (e.g. `npx @modelcontextprotocol/server-postgres`, `uvx mcp-server-git`)
- Agent / Client: (e.g. Claude Code, Cursor 0.40, Custom SDK)

**To Reproduce**
Steps to reproduce the behavior:
1. Run command `...`
2. Send JSON-RPC payload `...`
3. Observe error `...`

**Expected Behavior**
A clear description of what you expected to happen.

**Audit / Gateway Logs**
```json
Attach relevant lines from your audit sink or terminal output here.
```

**Environment**
- OS: [e.g. macOS 15.0, Ubuntu 24.04]
- Architecture: [e.g. arm64, amd64]
- Go Version: [e.g. 1.24.4]
- Sapphire Version / Commit: [e.g. 1.0.0, commit hash]
