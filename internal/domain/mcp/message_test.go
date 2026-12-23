package mcp

import (
	"encoding/json"
	"testing"
)

func TestMessageClassification(t *testing.T) {
	reqJSON := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT 1"}}}`
	var msg Message
	if err := json.Unmarshal([]byte(reqJSON), &msg); err != nil {
		t.Fatalf("failed to unmarshal request: %v", err)
	}

	if !msg.IsRequest() {
		t.Fatal("expected message to be classified as request")
	}

	params, err := msg.ParseToolCallParams()
	if err != nil {
		t.Fatalf("failed to parse tool call params: %v", err)
	}
	if params.Name != "query" {
		t.Fatalf("expected tool name 'query', got %q", params.Name)
	}

	// Test Response
	respJSON := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"OK"}]}}`
	var respMsg Message
	if err := json.Unmarshal([]byte(respJSON), &respMsg); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if !respMsg.IsResponse() {
		t.Fatal("expected message to be classified as response")
	}
}
