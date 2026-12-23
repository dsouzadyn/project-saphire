package mcp

import (
	"encoding/json"
	"fmt"
)

// Standard JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// Sapphire Security & Policy error codes (-32000 to -32099 reserved for server-defined).
const (
	CodePolicyViolation  = -32001
	CodeDLPViolation     = -32002
	CodeLoopDetected     = -32003
	CodeBudgetExceeded   = -32004
	CodeUnauthorizedRole = -32005
)

// Error represents a JSON-RPC 2.0 error object.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Error implements error interface.
func (e *Error) Error() string {
	return fmt.Sprintf("jsonrpc error (code=%d): %s", e.Code, e.Message)
}

// NewError creates an Error instance.
func NewError(code int, message string, data any) *Error {
	var rawData json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err == nil {
			rawData = b
		}
	}
	return &Error{
		Code:    code,
		Message: message,
		Data:    rawData,
	}
}

// NewPolicyViolationError creates an error representing policy denial.
func NewPolicyViolationError(toolName, reason string) *Error {
	return NewError(CodePolicyViolation, fmt.Sprintf("Access denied to tool %q: %s", toolName, reason), map[string]string{
		"tool":   toolName,
		"reason": reason,
	})
}

// NewDLPViolationError creates an error representing inbound prompt/data injection or forbidden content.
func NewDLPViolationError(reason string, findingCount int) *Error {
	return NewError(CodeDLPViolation, fmt.Sprintf("DLP violation blocked: %s", reason), map[string]any{
		"findings_count": findingCount,
		"reason":         reason,
	})
}

// NewLoopDetectedError creates an error when recursive execution loop is detected.
func NewLoopDetectedError(toolName, reason string) *Error {
	return NewError(CodeLoopDetected, fmt.Sprintf("Execution loop tripped on tool %q: %s", toolName, reason), map[string]string{
		"tool":   toolName,
		"reason": reason,
	})
}

// NewBudgetExceededError creates an error when session token or call budget is exceeded.
func NewBudgetExceededError(reason string) *Error {
	return NewError(CodeBudgetExceeded, fmt.Sprintf("Session budget limit reached: %s", reason), map[string]string{
		"reason": reason,
	})
}
