package dlp

import (
	"context"
)

// Direction indicates whether payload is inbound (client to server) or outbound (server to client).
type Direction string

const (
	DirectionInbound  Direction = "INBOUND"
	DirectionOutbound Direction = "OUTBOUND"
)

// Scanner defines the domain port for detecting sensitive patterns in payloads.
type Scanner interface {
	// Scan analyzes the provided raw bytes and returns all detected findings.
	Scan(ctx context.Context, payload []byte, direction Direction) ([]Finding, error)
}
