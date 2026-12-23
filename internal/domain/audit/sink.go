package audit

import "context"

// Sink defines the output port for emitting audit records to storage, SIEM, or logs.
type Sink interface {
	// Emit sends an audit record to the sink destination.
	Emit(ctx context.Context, record AuditRecord) error
	// Flush ensures all buffered audit records are written.
	Flush(ctx context.Context) error
	// Close releases any resources held by the sink.
	Close() error
}
