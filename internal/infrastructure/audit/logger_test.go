package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"sapphire/internal/domain/audit"
	"sapphire/internal/domain/policy"
)

func TestJSONLineSink(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONLineSink(&buf)

	rec := audit.AuditRecord{
		ID:            "rec-123",
		Timestamp:     time.Now().UTC(),
		SessionID:     "sess-abc",
		AgentID:       "agent-01",
		Direction:     audit.DirectionInbound,
		Method:        "tools/call",
		ToolName:      "read_file",
		Decision:      policy.EffectAllow,
		LatencyMicros: 450,
	}

	if err := sink.Emit(context.Background(), rec); err != nil {
		t.Fatalf("failed to emit: %v", err)
	}

	output := buf.Bytes()
	if len(output) == 0 || output[len(output)-1] != '\n' {
		t.Fatalf("expected trailing newline in json lines output")
	}

	var parsed audit.AuditRecord
	if err := json.Unmarshal(output, &parsed); err != nil {
		t.Fatalf("failed to unmarshal emitted audit line: %v", err)
	}

	if parsed.ID != rec.ID || parsed.ToolName != rec.ToolName {
		t.Fatalf("mismatched audit record fields: %+v", parsed)
	}
}
