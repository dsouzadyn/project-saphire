package session

import "fmt"

// Budget defines resource usage limits for an individual session.
type Budget struct {
	MaxCalls  int64 `json:"max_calls"`  // 0 = unlimited
	MaxTokens int64 `json:"max_tokens"` // 0 = unlimited
}

// Check evaluates whether the current metrics violate the configured budget.
func (b Budget) Check(currentCalls, currentTokens int64) (bool, string) {
	if b.MaxCalls > 0 && currentCalls >= b.MaxCalls {
		return false, fmt.Sprintf("session exceeded call limit (%d >= %d)", currentCalls, b.MaxCalls)
	}
	if b.MaxTokens > 0 && currentTokens >= b.MaxTokens {
		return false, fmt.Sprintf("session exceeded token limit (%d >= %d)", currentTokens, b.MaxTokens)
	}
	return true, ""
}
