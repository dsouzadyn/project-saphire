package policy

// Subject encapsulates the authenticated identity of the agent or caller.
type Subject struct {
	AgentID  string            `json:"agent_id"`
	Roles    []string          `json:"roles"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// HasRole checks whether the subject holds the specified role.
func (s Subject) HasRole(role string) bool {
	for _, r := range s.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// HasAnyRole checks whether the subject holds at least one of the candidate roles.
func (s Subject) HasAnyRole(candidates []string) bool {
	if len(candidates) == 0 {
		return true
	}
	for _, c := range candidates {
		if s.HasRole(c) {
			return true
		}
	}
	return false
}
