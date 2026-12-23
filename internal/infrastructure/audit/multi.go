package audit

import (
	"context"

	"sapphire/internal/domain/audit"
)

// MultiSink fans out emitted audit records to multiple destinations (e.g. local log + remote SIEM).
type MultiSink struct {
	sinks []audit.Sink
}

// NewMultiSink combines multiple sinks into one.
func NewMultiSink(sinks ...audit.Sink) *MultiSink {
	filtered := make([]audit.Sink, 0, len(sinks))
	for _, s := range sinks {
		if s != nil {
			filtered = append(filtered, s)
		}
	}
	return &MultiSink{sinks: filtered}
}

// Emit broadcasts the audit record to all attached sinks.
func (m *MultiSink) Emit(ctx context.Context, record audit.AuditRecord) error {
	var firstErr error
	for _, s := range m.sinks {
		if err := s.Emit(ctx, record); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Flush flushes all attached sinks.
func (m *MultiSink) Flush(ctx context.Context) error {
	var firstErr error
	for _, s := range m.sinks {
		if err := s.Flush(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close closes all attached sinks.
func (m *MultiSink) Close() error {
	var firstErr error
	for _, s := range m.sinks {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
