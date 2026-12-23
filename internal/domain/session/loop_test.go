package session

import (
	"testing"
	"time"
)

func TestLoopDetectorIdenticalCalls(t *testing.T) {
	detector := NewLoopDetector(10*time.Second, 3)
	now := time.Now()

	// Call 1
	isLoop, _ := detector.RecordAndCheck("search_db", []byte(`{"query": "users"}`), now)
	if isLoop {
		t.Fatal("unexpected loop on call 1")
	}

	// Call 2
	isLoop, _ = detector.RecordAndCheck("search_db", []byte(`{"query": "users"}`), now.Add(1*time.Second))
	if isLoop {
		t.Fatal("unexpected loop on call 2")
	}

	// Call 3: should trip max repetition threshold (3)
	isLoop, reason := detector.RecordAndCheck("search_db", []byte(`{"query": "users"}`), now.Add(2*time.Second))
	if !isLoop {
		t.Fatal("expected loop detection on call 3")
	}
	if reason == "" {
		t.Fatal("expected reason message")
	}
}

func TestLoopDetectorPingPong(t *testing.T) {
	detector := NewLoopDetector(30*time.Second, 10)
	now := time.Now()

	// Alternating sequence: A -> B -> A -> B -> A -> B
	sequence := []string{"toolA", "toolB", "toolA", "toolB", "toolA", "toolB"}
	var lastLoop bool
	for i, tool := range sequence {
		var reason string
		lastLoop, reason = detector.RecordAndCheck(tool, []byte(`{}`), now.Add(time.Duration(i)*time.Second))
		if i == 5 && !lastLoop {
			t.Fatal("expected ping-pong loop detection at step 6")
		}
		_ = reason
	}
}
