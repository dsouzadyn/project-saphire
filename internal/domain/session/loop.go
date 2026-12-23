package session

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// CallSignature identifies an individual tool invocation by tool name and argument hash.
type CallSignature struct {
	ToolName  string
	ArgsHash  string
	Timestamp time.Time
}

// LoopDetector monitors recent tool invocations within a sliding time window.
type LoopDetector struct {
	mu           sync.Mutex
	windowSize   time.Duration
	maxRepetition int
	history      []CallSignature
}

// NewLoopDetector creates a loop detector.
// maxRepetition: maximum number of identical calls allowed within windowSize.
func NewLoopDetector(windowSize time.Duration, maxRepetition int) *LoopDetector {
	if windowSize <= 0 {
		windowSize = 15 * time.Second
	}
	if maxRepetition <= 0 {
		maxRepetition = 4
	}
	return &LoopDetector{
		windowSize:    windowSize,
		maxRepetition: maxRepetition,
		history:       make([]CallSignature, 0, 32),
	}
}

// ComputeArgsHash generates a compact SHA256 hex string from raw argument bytes.
func ComputeArgsHash(args []byte) string {
	h := sha256.Sum256(args)
	return hex.EncodeToString(h[:8])
}

// RecordAndCheck registers a call and evaluates whether an infinite loop has occurred.
// Returns (isLoop, reason).
func (ld *LoopDetector) RecordAndCheck(toolName string, args []byte, now time.Time) (bool, string) {
	ld.mu.Lock()
	defer ld.mu.Unlock()

	hash := ComputeArgsHash(args)
	sig := CallSignature{
		ToolName:  toolName,
		ArgsHash:  hash,
		Timestamp: now,
	}

	// Evict entries outside the sliding window
	cutoff := now.Add(-ld.windowSize)
	validIdx := 0
	for i, entry := range ld.history {
		if entry.Timestamp.After(cutoff) {
			validIdx = i
			break
		}
	}
	if validIdx > 0 {
		ld.history = append(ld.history[:0], ld.history[validIdx:]...)
	}

	// Count occurrences of identical signature in current window
	identicalCount := 1
	for _, entry := range ld.history {
		if entry.ToolName == toolName && entry.ArgsHash == hash {
			identicalCount++
		}
	}

	// Append current signature
	ld.history = append(ld.history, sig)

	if identicalCount >= ld.maxRepetition {
		return true, fmt.Sprintf("tool %q called with identical arguments %d times within %v", toolName, identicalCount, ld.windowSize)
	}

	// Check ping-pong pattern: A -> B -> A -> B -> A -> B
	n := len(ld.history)
	if n >= 6 {
		a := ld.history[n-1].ToolName
		b := ld.history[n-2].ToolName
		if a != b &&
			ld.history[n-3].ToolName == a &&
			ld.history[n-4].ToolName == b &&
			ld.history[n-5].ToolName == a &&
			ld.history[n-6].ToolName == b {
			return true, fmt.Sprintf("alternating ping-pong loop detected between tools %q and %q", a, b)
		}
	}

	return false, ""
}

// Reset clears the call history.
func (ld *LoopDetector) Reset() {
	ld.mu.Lock()
	defer ld.mu.Unlock()
	ld.history = ld.history[:0]
}
