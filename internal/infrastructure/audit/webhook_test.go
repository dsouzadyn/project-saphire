package audit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"sapphire/internal/domain/audit"
)

func TestWebhookSinkBatchDelivery(t *testing.T) {
	var mu sync.Mutex
	var receivedRecords []audit.AuditRecord

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-SIEM-Token") != "secret-token-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var batch []audit.AuditRecord
		if err := json.Unmarshal(b, &batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		receivedRecords = append(receivedRecords, batch...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := WebhookConfig{
		Endpoint: server.URL,
		Headers: map[string]string{
			"X-SIEM-Token": "secret-token-123",
		},
		BatchSize:     5,
		FlushInterval: 50 * time.Millisecond,
		BufferSize:    100,
	}

	sink := NewWebhookSink(cfg)

	// Emit 7 records
	for i := range 7 {
		rec := audit.AuditRecord{
			ID:        string(rune('A' + i)),
			SessionID: "sess-test",
			AgentID:   "agent-01",
			Method:    "tools/call",
		}
		if err := sink.Emit(context.Background(), rec); err != nil {
			t.Fatalf("failed to emit: %v", err)
		}
	}

	// Close forces flush of all pending items
	if err := sink.Close(); err != nil {
		t.Fatalf("failed to close sink: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(receivedRecords) != 7 {
		t.Fatalf("expected 7 records received by SIEM endpoint, got %d", len(receivedRecords))
	}
}
