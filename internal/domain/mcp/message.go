package mcp

import (
	"encoding/json"
	"fmt"
)

// Standard MCP JSON-RPC method identifiers.
const (
	MethodInitialize             = "initialize"
	MethodNotificationsInit      = "notifications/initialized"
	MethodPing                   = "ping"
	MethodToolsList              = "tools/list"
	MethodToolsCall              = "tools/call"
	MethodResourcesList          = "resources/list"
	MethodResourcesRead          = "resources/read"
	MethodResourcesSubscribe     = "resources/subscribe"
	MethodPromptsList            = "prompts/list"
	MethodPromptsGet             = "prompts/get"
	MethodLoggingSetLevel        = "logging/setLevel"
)

// RawID encapsulates JSON-RPC ID which can be string, integer, or null.
type RawID struct {
	raw json.RawMessage
}

// NewID creates a RawID from string or integer.
func NewID(v any) (RawID, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return RawID{}, err
	}
	return RawID{raw: b}, nil
}

// String returns the raw JSON representation of ID.
func (id RawID) String() string {
	if len(id.raw) == 0 {
		return "null"
	}
	return string(id.raw)
}

// Raw returns the underlying bytes.
func (id RawID) Raw() json.RawMessage {
	return id.raw
}

// UnmarshalJSON implements json.Unmarshaler.
func (id *RawID) UnmarshalJSON(b []byte) error {
	id.raw = append(id.raw[:0], b...)
	return nil
}

// MarshalJSON implements json.Marshaler.
func (id RawID) MarshalJSON() ([]byte, error) {
	if len(id.raw) == 0 {
		return []byte("null"), nil
	}
	return id.raw, nil
}

// Message represents a standardized JSON-RPC 2.0 message framing.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *RawID          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// IsRequest reports whether the message is a request (has method and non-null ID).
func (m *Message) IsRequest() bool {
	return m.Method != "" && m.ID != nil
}

// IsNotification reports whether the message is a notification (method with no ID).
func (m *Message) IsNotification() bool {
	return m.Method != "" && m.ID == nil
}

// IsResponse reports whether the message is a response (has result or error, with ID).
func (m *Message) IsResponse() bool {
	return m.Method == "" && m.ID != nil && (len(m.Result) > 0 || m.Error != nil)
}

// ToolCallParams encapsulates params for tools/call method.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// ParseToolCallParams unmarshals tool call parameters from raw message params.
func (m *Message) ParseToolCallParams() (*ToolCallParams, error) {
	if m.Method != MethodToolsCall {
		return nil, fmt.Errorf("message is not tools/call: %s", m.Method)
	}
	var params ToolCallParams
	if err := json.Unmarshal(m.Params, &params); err != nil {
		return nil, fmt.Errorf("invalid tools/call params: %w", err)
	}
	return &params, nil
}

// Content represents a typed content block in an MCP result.
type Content struct {
	Type     string `json:"type"` // "text", "image", "resource"
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MIMEType string `json:"mimeType,omitempty"`
}

// ToolCallResult represents standard MCP tools/call return payload.
type ToolCallResult struct {
	Content []Content `json:"content"`
	IsError bool      `json:"isError,omitempty"`
}

// ResourceContent represents content returned by resources/read.
type ResourceContent struct {
	URI      string `json:"uri"`
	MIMEType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"`
}

// ResourceReadResult represents result payload for resources/read.
type ResourceReadResult struct {
	Contents []ResourceContent `json:"contents"`
}
