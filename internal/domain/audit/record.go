package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"sapphire/internal/domain/dlp"
	"sapphire/internal/domain/policy"
)

// GenesisHash is the PrevHash used for the first record in a tamper-proof audit chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Direction distinguishes inbound agent requests from outbound server responses.
type Direction string

const (
	DirectionInbound  Direction = "INBOUND"
	DirectionOutbound Direction = "OUTBOUND"
)

// AuditRecord represents an immutable log of an intercepted and inspected MCP interaction.
type AuditRecord struct {
	ID                string            `json:"id"`
	Timestamp         time.Time         `json:"timestamp"`
	SessionID         string            `json:"session_id"`
	AgentID           string            `json:"agent_id"`
	Roles             []string          `json:"roles,omitempty"`
	Direction         Direction         `json:"direction"`
	Method            string            `json:"method"`
	ToolName          string            `json:"tool_name,omitempty"`
	Decision          policy.Effect     `json:"decision"`
	Violations        []string          `json:"violations,omitempty"`
	FindingsCount     int               `json:"findings_count"`
	FindingCategories []dlp.Category    `json:"finding_categories,omitempty"`
	PayloadSizeBytes  int               `json:"payload_size_bytes"`
	LatencyMicros     int64             `json:"latency_micros"`
	Error             string            `json:"error,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	PrevHash          string            `json:"prev_hash,omitempty"`
	Hash              string            `json:"hash,omitempty"`
}

// ComputeHash returns the deterministic SHA-256 hex digest of the record (excluding the Hash field itself).
func (r AuditRecord) ComputeHash() (string, error) {
	canonical := r
	canonical.Hash = ""
	b, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("failed marshaling audit record for hashing: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyChain validates that a sequence of AuditRecords forms an unbroken SHA-256 hash chain.
func VerifyChain(records []AuditRecord) error {
	expectedPrev := GenesisHash
	for i, rec := range records {
		if rec.Hash == "" {
			return fmt.Errorf("record %d (%s): missing hash", i+1, rec.ID)
		}
		if rec.PrevHash != expectedPrev {
			return fmt.Errorf("record %d (%s): prev_hash mismatch (expected %s, got %s)", i+1, rec.ID, expectedPrev, rec.PrevHash)
		}
		computed, err := rec.ComputeHash()
		if err != nil {
			return fmt.Errorf("record %d (%s): %w", i+1, rec.ID, err)
		}
		if rec.Hash != computed {
			return fmt.Errorf("record %d (%s): hash mismatch (tampering detected)", i+1, rec.ID)
		}
		expectedPrev = rec.Hash
	}
	return nil
}
