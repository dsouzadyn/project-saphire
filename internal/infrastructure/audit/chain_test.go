package audit

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	domainAudit "sapphire/internal/domain/audit"
	"sapphire/internal/domain/policy"
)

func TestHashChainSinkValidAndTamperDetection(t *testing.T) {
	var buf bytes.Buffer
	base := NewJSONLineSink(&buf)
	chained := NewHashChainSink(base)

	now := time.Now().UTC().Truncate(time.Microsecond)
	for i, tool := range []string{"fetch_logs", "query_data", "execute_sql"} {
		rec := domainAudit.AuditRecord{
			ID:        tool + "-rec",
			Timestamp: now.Add(time.Duration(i) * time.Second),
			SessionID: "sess-chain",
			AgentID:   "agent-1",
			Direction: domainAudit.DirectionInbound,
			Method:    "tools/call",
			ToolName:  tool,
			Decision:  policy.EffectAllow,
		}
		if err := chained.Emit(context.Background(), rec); err != nil {
			t.Fatalf("emit %d failed: %v", i, err)
		}
	}

	// 1. Valid chain passes verification
	raw := buf.String()
	count, err := VerifyJSONLines(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("expected valid chain, got error: %v", err)
	}
	if count != 3 {
		t.Fatalf("expected 3 verified records, got %d", count)
	}

	// 2. Modified field breaks hash verification
	tampered := strings.Replace(raw, `"query_data"`, `"drop_database"`, 1)
	if _, err := VerifyJSONLines(strings.NewReader(tampered)); err == nil {
		t.Fatal("expected tampering error when modifying a record field")
	}

	// 3. Deleted middle record breaks prev_hash link
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	deleted := lines[0] + "\n" + lines[2] + "\n"
	if _, err := VerifyJSONLines(strings.NewReader(deleted)); err == nil {
		t.Fatal("expected tampering error when deleting a middle record")
	}

	// 4. Reordered records break prev_hash link
	reordered := lines[1] + "\n" + lines[0] + "\n" + lines[2] + "\n"
	if _, err := VerifyJSONLines(strings.NewReader(reordered)); err == nil {
		t.Fatal("expected tampering error when reordering records")
	}
}
