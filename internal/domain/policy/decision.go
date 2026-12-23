package policy

// Effect represents the outcome of an authorization or inspection evaluation.
type Effect string

const (
	EffectAllow               Effect = "ALLOW"
	EffectDeny                Effect = "DENY"
	EffectSanitize            Effect = "SANITIZE"
	EffectRequireConfirmation Effect = "REQUIRE_CONFIRMATION"
)

// Decision encapsulates the outcome of a policy check.
type Decision struct {
	Effect     Effect   `json:"effect"`
	Reason     string   `json:"reason,omitempty"`
	Violations []string `json:"violations,omitempty"`
}

// IsAllowed returns true if the decision permits execution.
func (d Decision) IsAllowed() bool {
	return d.Effect == EffectAllow || d.Effect == EffectSanitize
}

// IsDeny returns true if the decision strictly forbids execution.
func (d Decision) IsDeny() bool {
	return d.Effect == EffectDeny
}

// Allow creates an allow decision.
func Allow() Decision {
	return Decision{Effect: EffectAllow}
}

// Deny creates a deny decision with a given reason.
func Deny(reason string, violations ...string) Decision {
	return Decision{
		Effect:     EffectDeny,
		Reason:     reason,
		Violations: violations,
	}
}

// Sanitize creates a sanitize decision.
func Sanitize(reason string) Decision {
	return Decision{
		Effect: EffectSanitize,
		Reason: reason,
	}
}
