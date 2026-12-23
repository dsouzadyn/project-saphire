package policy

// ToolRule defines access policies and argument constraints for a specific tool.
type ToolRule struct {
	ToolName           string   `json:"tool_name"`
	AllowedRoles       []string `json:"allowed_roles,omitempty"`
	DeniedRoles        []string `json:"denied_roles,omitempty"`
	RequireSanitize    bool     `json:"require_sanitize"`
	MaxArgumentBytes   int      `json:"max_argument_bytes,omitempty"`
	ForbiddenArguments []string `json:"forbidden_arguments,omitempty"` // simple substrings or patterns
	Enabled            bool     `json:"enabled"`
}

// IsSubjectAllowed tests if the given subject is permitted to invoke this tool.
func (r *ToolRule) IsSubjectAllowed(subject Subject) (bool, string) {
	if !r.Enabled {
		return false, "tool is disabled by policy"
	}

	// Check explicit denies first
	if len(r.DeniedRoles) > 0 && subject.HasAnyRole(r.DeniedRoles) {
		return false, "subject possesses an explicitly denied role"
	}

	// Check allow list if present
	if len(r.AllowedRoles) > 0 && !subject.HasAnyRole(r.AllowedRoles) {
		return false, "subject lacks required role for tool invocation"
	}

	return true, ""
}
