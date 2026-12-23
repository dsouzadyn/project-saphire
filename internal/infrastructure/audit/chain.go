package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"

	domainAudit "sapphire/internal/domain/audit"
)

// HashChainSink wraps an underlying audit.Sink and stamps every emitted record
// with a sequential SHA-256 hash chain (PrevHash -> Hash) for tamper-evident compliance logs.
type HashChainSink struct {
	mu       sync.Mutex
	next     domainAudit.Sink
	lastHash string
}

// NewHashChainSink creates a tamper-proof hash-chaining decorator around an existing sink.
func NewHashChainSink(next domainAudit.Sink) *HashChainSink {
	return &HashChainSink{
		next:     next,
		lastHash: domainAudit.GenesisHash,
	}
}

// Emit attaches PrevHash and Hash to the record and forwards it strictly in chain order.
func (s *HashChainSink) Emit(ctx context.Context, record domainAudit.AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	record.PrevHash = s.lastHash
	hash, err := record.ComputeHash()
	if err != nil {
		return err
	}
	record.Hash = hash

	if err := s.next.Emit(ctx, record); err != nil {
		return err
	}
	s.lastHash = hash
	return nil
}

// Flush delegates flushing to the wrapped sink.
func (s *HashChainSink) Flush(ctx context.Context) error {
	return s.next.Flush(ctx)
}

// Close delegates closing to the wrapped sink.
func (s *HashChainSink) Close() error {
	return s.next.Close()
}

// VerifyJSONLines reads newline-delimited JSON audit records and verifies their SHA-256 hash chain.
// Returns the number of verified records, or an error pinpointing the first invalid or tampered line.
func VerifyJSONLines(r io.Reader) (int, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var records []domainAudit.AuditRecord
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec domainAudit.AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return 0, fmt.Errorf("line %d: invalid JSON audit record: %w", lineNum, err)
		}
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("error reading audit log: %w", err)
	}

	if err := domainAudit.VerifyChain(records); err != nil {
		return 0, err
	}
	return len(records), nil
}
