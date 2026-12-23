package stdio

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"sapphire/internal/application/proxy"
	"sapphire/internal/domain/dlp"
	"sapphire/internal/domain/policy"
	"sapphire/internal/domain/session"
	auditInfra "sapphire/internal/infrastructure/audit"
	dlpInfra "sapphire/internal/infrastructure/dlp"
)

func TestStdioProxyEndToEnd(t *testing.T) {
	// Setup test policy allowing 'echo' tool
	pset := policy.NewPolicySet("1.0", policy.EffectDeny)
	pset.AddToolRule(policy.ToolRule{
		ToolName:        "echo",
		AllowedRoles:    []string{"dev"},
		RequireSanitize: true,
		Enabled:         true,
	})

	scanner := dlpInfra.NewRegexScanner()
	redactor := dlp.NewRedactor(dlp.StrategyCategoryTag)

	var auditBuf bytes.Buffer
	sink := auditInfra.NewJSONLineSink(&auditBuf)

	pipeline := proxy.NewPipeline(pset, scanner, redactor, sink)
	sess := session.NewSession(
		"sess-stdio-test",
		policy.Subject{AgentID: "agent-1", Roles: []string{"dev"}},
		session.Budget{MaxCalls: 10, MaxTokens: 10000},
		10*time.Second,
		3,
	)

	// We use 'cat' as the upstream echo server
	serverProxy := NewServerProxy(pipeline, sess, "cat")

	// Simulated client input with:
	// 1. Inbound request with tool 'echo'
	// 2. Outbound simulated response that will bounce back through 'cat' containing AWS key
	clientIn := bytes.NewBufferString(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}` + "\n" +
			`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Found key AKIAIOSFODNN7EXAMPLE"}]}}` + "\n",
	)

	var clientOut bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Run stdio proxy with pipe input
	err := serverProxy.Run(ctx, clientIn, &clientOut)
	if err != nil && !strings.Contains(err.Error(), "signal: killed") && !strings.Contains(err.Error(), "context canceled") {
		// Normal completion on EOF
	}

	outStr := clientOut.String()

	// Verify outbound secret redaction occurred
	if strings.Contains(outStr, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected AWS key to be redacted, got: %s", outStr)
	}

	if !strings.Contains(outStr, "[REDACTED_CLOUD_SECRET]") {
		t.Fatalf("expected [REDACTED_CLOUD_SECRET] in output, got: %s", outStr)
	}

	// Verify audit logs were written
	if auditBuf.Len() == 0 {
		t.Fatal("expected audit log records to be emitted")
	}
}
