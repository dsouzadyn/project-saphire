package audit

import (
	"context"
	"encoding/json"
	"io"
	"sync"

	"sapphire/internal/domain/audit"
)

// JSONLineSink writes structured audit records to an io.Writer as individual newline-delimited JSON objects.
type JSONLineSink struct {
	mu     sync.Mutex
	writer io.Writer
}

// NewJSONLineSink creates a sink targeting any io.Writer.
func NewJSONLineSink(w io.Writer) *JSONLineSink {
	return &JSONLineSink{writer: w}
}

// Emit serializes the audit record to JSON and writes it with a trailing newline.
func (s *JSONLineSink) Emit(ctx context.Context, record audit.AuditRecord) error {
	b, err := json.Marshal(record)
	if err != nil {
		return err
	}
	b = append(b, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.writer.Write(b)
	return err
}

// Flush fulfills the audit.Sink interface.
func (s *JSONLineSink) Flush(ctx context.Context) error {
	if flusher, ok := s.writer.(interface{ Flush() error }); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		return flusher.Flush()
	}
	return nil
}

// Close fulfills the audit.Sink interface.
func (s *JSONLineSink) Close() error {
	if closer, ok := s.writer.(io.Closer); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		return closer.Close()
	}
	return nil
}
