package session

import (
	"sync"
	"time"

	"sapphire/internal/domain/policy"
)

// State represents the lifecycle state of an agent session.
type State string

const (
	StateActive     State = "ACTIVE"
	StateSuspended  State = "SUSPENDED"
	StateTerminated State = "TERMINATED"
)

// Session is the aggregate root representing an active AI agent's connection.
type Session struct {
	mu              sync.RWMutex
	ID              string         `json:"id"`
	Subject         policy.Subject `json:"subject"`
	CreatedAt       time.Time      `json:"created_at"`
	LastActiveAt    time.Time      `json:"last_active_at"`
	State           State          `json:"state"`
	TotalCalls      int64          `json:"total_calls"`
	EstimatedTokens int64          `json:"estimated_tokens"`
	Budget          Budget         `json:"budget"`
	loopDetector    *LoopDetector
}

// NewSession creates an initialized Session aggregate.
func NewSession(id string, subject policy.Subject, budget Budget, loopWindow time.Duration, loopMaxRep int) *Session {
	now := time.Now().UTC()
	return &Session{
		ID:              id,
		Subject:         subject,
		CreatedAt:       now,
		LastActiveAt:    now,
		State:           StateActive,
		Budget:          budget,
		loopDetector:    NewLoopDetector(loopWindow, loopMaxRep),
	}
}

// RecordToolCall evaluates loop detection and budget constraints on an inbound tool call.
// Returns (ok, violationReason).
func (s *Session) RecordToolCall(toolName string, args []byte, now time.Time) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.State != StateActive {
		return false, "session is not active"
	}

	s.LastActiveAt = now
	s.TotalCalls++

	// 1. Budget check
	if ok, reason := s.Budget.Check(s.TotalCalls, s.EstimatedTokens); !ok {
		s.State = StateSuspended
		return false, reason
	}

	// 2. Loop detection check
	if isLoop, reason := s.loopDetector.RecordAndCheck(toolName, args, now); isLoop {
		return false, reason
	}

	return true, ""
}

// AddTokens increments the estimated token count and evaluates budget constraints.
func (s *Session) AddTokens(tokens int64) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.EstimatedTokens += tokens
	if ok, reason := s.Budget.Check(s.TotalCalls, s.EstimatedTokens); !ok {
		s.State = StateSuspended
		return false, reason
	}
	return true, ""
}

// Terminate transitions the session to terminated state.
func (s *Session) Terminate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.State = StateTerminated
}

// IsActive checks if the session is currently active.
func (s *Session) IsActive() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.State == StateActive
}
