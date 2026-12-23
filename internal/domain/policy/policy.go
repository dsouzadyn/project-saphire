package policy

import (
	"bytes"
	"context"
	"fmt"
)

// PolicySet represents the aggregate root containing all security and authorization rules.
type PolicySet struct {
	Version                string              `json:"version"`
	DefaultEffect          Effect              `json:"default_effect"`
	StrictMode             bool                `json:"strict_mode"`
	GlobalMaxArgumentBytes int                 `json:"global_max_argument_bytes"`
	ToolRules              map[string]ToolRule `json:"tool_rules"`
}

// NewPolicySet creates a fresh PolicySet with safe enterprise defaults.
func NewPolicySet(version string, defaultEffect Effect) *PolicySet {
	if defaultEffect == "" {
		defaultEffect = EffectAllow
	}
	return &PolicySet{
		Version:                version,
		DefaultEffect:          defaultEffect,
		StrictMode:             false,
		GlobalMaxArgumentBytes: 1024 * 1024, // 1MB default
		ToolRules:              make(map[string]ToolRule),
	}
}

// AddToolRule adds or replaces a tool rule in the policy set.
func (p *PolicySet) AddToolRule(rule ToolRule) {
	p.ToolRules[rule.ToolName] = rule
}

// EvaluateToolCall checks permissions and payload constraints for a tool call.
func (p *PolicySet) EvaluateToolCall(subject Subject, toolName string, args []byte) Decision {
	// 1. Check payload size constraint
	if p.GlobalMaxArgumentBytes > 0 && len(args) > p.GlobalMaxArgumentBytes {
		return Deny(fmt.Sprintf("argument size %d exceeds global limit %d", len(args), p.GlobalMaxArgumentBytes))
	}

	rule, exists := p.ToolRules[toolName]
	if !exists {
		if p.StrictMode {
			return Deny(fmt.Sprintf("tool %q is not explicitly registered in strict mode", toolName))
		}
		if p.DefaultEffect == EffectDeny {
			return Deny(fmt.Sprintf("tool %q is not authorized by default policy", toolName))
		}
		return Allow()
	}

	// 2. Evaluate subject permissions
	allowed, reason := rule.IsSubjectAllowed(subject)
	if !allowed {
		return Deny(reason)
	}

	// 3. Tool-specific size constraint
	if rule.MaxArgumentBytes > 0 && len(args) > rule.MaxArgumentBytes {
		return Deny(fmt.Sprintf("argument size %d exceeds tool limit %d", len(args), rule.MaxArgumentBytes))
	}

	// 4. Forbidden argument keywords/substrings
	for _, forbidden := range rule.ForbiddenArguments {
		if bytes.Contains(args, []byte(forbidden)) {
			return Deny(fmt.Sprintf("argument contains forbidden pattern %q", forbidden))
		}
	}

	if rule.RequireSanitize {
		return Sanitize("tool policy specifies mandatory output sanitization")
	}

	return Allow()
}

// Evaluator is the domain port for evaluating policies.
type Evaluator interface {
	Evaluate(ctx context.Context, subject Subject, toolName string, args []byte) Decision
}
