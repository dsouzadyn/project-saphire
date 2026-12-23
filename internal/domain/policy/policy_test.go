package policy

import (
	"testing"
)

func TestPolicyEvaluation(t *testing.T) {
	pset := NewPolicySet("1.0", EffectDeny)
	pset.AddToolRule(ToolRule{
		ToolName:           "read_file",
		AllowedRoles:       []string{"developer", "admin"},
		DeniedRoles:        []string{"guest"},
		ForbiddenArguments: []string{"/etc/shadow", "/etc/passwd"},
		Enabled:            true,
	})

	devSubject := Subject{
		AgentID: "agent-1",
		Roles:   []string{"developer"},
	}

	guestSubject := Subject{
		AgentID: "agent-2",
		Roles:   []string{"guest"},
	}

	// 1. Allowed call
	dec := pset.EvaluateToolCall(devSubject, "read_file", []byte(`{"path": "/var/log/app.log"}`))
	if !dec.IsAllowed() {
		t.Fatalf("expected allowed, got: %v", dec)
	}

	// 2. Denied call (forbidden argument)
	dec = pset.EvaluateToolCall(devSubject, "read_file", []byte(`{"path": "/etc/shadow"}`))
	if dec.IsAllowed() {
		t.Fatalf("expected denied for /etc/shadow, got allowed")
	}

	// 3. Denied call (guest role denied)
	dec = pset.EvaluateToolCall(guestSubject, "read_file", []byte(`{"path": "/var/log/app.log"}`))
	if dec.IsAllowed() {
		t.Fatalf("expected denied for guest, got allowed")
	}

	// 4. Default deny on unregistered tool
	dec = pset.EvaluateToolCall(devSubject, "delete_database", []byte(`{}`))
	if dec.IsAllowed() {
		t.Fatalf("expected unregistered tool to be denied by default")
	}
}
