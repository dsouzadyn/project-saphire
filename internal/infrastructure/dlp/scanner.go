package dlp

import (
	"context"
	"math"
	"regexp"

	"sapphire/internal/domain/dlp"
)

type compiledRule struct {
	rule    dlp.Rule
	pattern *regexp.Regexp
}

// RegexScanner is an infrastructure implementation of dlp.Scanner using pre-compiled regex engines.
type RegexScanner struct {
	inboundRules  []compiledRule
	outboundRules []compiledRule
}

// NewRegexScanner constructs a scanner loaded with standard enterprise DLP and injection patterns.
func NewRegexScanner() *RegexScanner {
	s := &RegexScanner{
		inboundRules:  make([]compiledRule, 0),
		outboundRules: make([]compiledRule, 0),
	}
	s.loadDefaultRules()
	return s
}

func (s *RegexScanner) loadDefaultRules() {
	// Inbound: Injection & Traversal rules
	s.addInboundRule(
		dlp.Rule{
			ID: "INJ-001", Name: "Prompt Injection Override",
			Category: dlp.CategoryPromptInjection, Severity: dlp.SeverityCritical, Enabled: true,
		},
		`(?i)\b(ignore\s+(all\s+)?previous\s+instructions|system\s+prompt\s+override|disregard\s+(the\s+)?above\s+instructions)\b`,
	)

	s.addInboundRule(
		dlp.Rule{
			ID: "INJ-002", Name: "Command Injection Pattern",
			Category: dlp.CategoryCommandInjection, Severity: dlp.SeverityCritical, Enabled: true,
		},
		`(?i)(?:;|\&{1,2}|\|{1,2}|`+"`"+`|\$\()\s*(?:rm\s+-rf|curl|wget|nc\s+-e|bash\s+-i|sh\s+-i)\b`,
	)

	s.addInboundRule(
		dlp.Rule{
			ID: "INJ-003", Name: "Path Traversal Pattern",
			Category: dlp.CategoryPathTraversal, Severity: dlp.SeverityHigh, Enabled: true,
		},
		`(?:\.\.[/\\]){2,}`,
	)

	// Outbound: Secret, Token, PII, and Credential rules
	s.addOutboundRule(
		dlp.Rule{
			ID: "SEC-001", Name: "AWS Access Key ID",
			Category: dlp.CategoryCloudSecret, Severity: dlp.SeverityCritical, Enabled: true,
		},
		`\b(AKIA|ASIA|AROA)[0-9A-Z]{16}\b`,
	)

	s.addOutboundRule(
		dlp.Rule{
			ID: "SEC-004", Name: "AWS Secret Access Key",
			Category: dlp.CategoryCloudSecret, Severity: dlp.SeverityCritical, Enabled: true,
		},
		`(?i)aws_secret_access_key\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}["']?`,
	)

	s.addOutboundRule(
		dlp.Rule{
			ID: "SEC-002", Name: "GitHub Personal Token",
			Category: dlp.CategoryAPIKey, Severity: dlp.SeverityCritical, Enabled: true,
		},
		`\bgh[pousr]_[A-Za-z0-9_]{36,}\b`,
	)

	s.addOutboundRule(
		dlp.Rule{
			ID: "SEC-005", Name: "Slack API Token",
			Category: dlp.CategoryAPIKey, Severity: dlp.SeverityCritical, Enabled: true,
		},
		`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`,
	)

	s.addOutboundRule(
		dlp.Rule{
			ID: "SEC-006", Name: "HTTP Bearer Token",
			Category: dlp.CategoryAPIKey, Severity: dlp.SeverityHigh, Enabled: true,
		},
		`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*\b`,
	)

	s.addOutboundRule(
		dlp.Rule{
			ID: "SEC-003", Name: "Private RSA / OpenSSH Key",
			Category: dlp.CategoryPrivateKey, Severity: dlp.SeverityCritical, Enabled: true,
		},
		`-----BEGIN (?:RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY-----`,
	)

	s.addOutboundRule(
		dlp.Rule{
			ID: "PII-001", Name: "US Social Security Number",
			Category: dlp.CategoryPII, Severity: dlp.SeverityHigh, Enabled: true,
		},
		`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`,
	)

	s.addOutboundRule(
		dlp.Rule{
			ID: "PII-002", Name: "Email Address",
			Category: dlp.CategoryPII, Severity: dlp.SeverityMedium, Enabled: true,
		},
		`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`,
	)

	s.addOutboundRule(
		dlp.Rule{
			ID: "NET-001", Name: "Internal RFC1918 Private IP",
			Category: dlp.CategoryInternalCredential, Severity: dlp.SeverityLow, Enabled: true,
		},
		`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b`,
	)
}

func (s *RegexScanner) addInboundRule(rule dlp.Rule, pattern string) {
	re := regexp.MustCompile(pattern)
	s.inboundRules = append(s.inboundRules, compiledRule{rule: rule, pattern: re})
}

func (s *RegexScanner) addOutboundRule(rule dlp.Rule, pattern string) {
	re := regexp.MustCompile(pattern)
	s.outboundRules = append(s.outboundRules, compiledRule{rule: rule, pattern: re})
}

// AddRule compiles and registers a custom inbound or outbound DLP rule.
func (s *RegexScanner) AddRule(direction dlp.Direction, rule dlp.Rule, pattern string) error {
	if pattern == "" {
		return &InvalidRuleError{RuleID: rule.ID, Reason: "pattern must not be empty"}
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return &InvalidRuleError{RuleID: rule.ID, Reason: err.Error()}
	}
	cr := compiledRule{rule: rule, pattern: re}
	if direction == dlp.DirectionInbound {
		s.inboundRules = append(s.inboundRules, cr)
	} else {
		s.outboundRules = append(s.outboundRules, cr)
	}
	return nil
}

// DisableRule disables any built-in or custom rule matching the given rule ID.
func (s *RegexScanner) DisableRule(id string) bool {
	found := false
	for i := range s.inboundRules {
		if s.inboundRules[i].rule.ID == id {
			s.inboundRules[i].rule.Enabled = false
			found = true
		}
	}
	for i := range s.outboundRules {
		if s.outboundRules[i].rule.ID == id {
			s.outboundRules[i].rule.Enabled = false
			found = true
		}
	}
	return found
}

// InvalidRuleError describes an invalid custom DLP rule specification.
type InvalidRuleError struct {
	RuleID string
	Reason string
}

func (e *InvalidRuleError) Error() string {
	return "invalid DLP rule " + e.RuleID + ": " + e.Reason
}

// Scan scans payload for findings matching configured rules.
func (s *RegexScanner) Scan(ctx context.Context, payload []byte, direction dlp.Direction) ([]dlp.Finding, error) {
	if len(payload) == 0 {
		return nil, nil
	}

	var rules []compiledRule
	if direction == dlp.DirectionInbound {
		rules = s.inboundRules
	} else {
		rules = s.outboundRules
	}

	findings := make([]dlp.Finding, 0, 4)

	for _, cr := range rules {
		if !cr.rule.Enabled {
			continue
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		locs := cr.pattern.FindAllIndex(payload, -1)
		for _, loc := range locs {
			start, end := loc[0], loc[1]
			matchedText := string(payload[start:end])

			findings = append(findings, dlp.Finding{
				RuleID:      cr.rule.ID,
				RuleName:    cr.rule.Name,
				Category:    cr.rule.Category,
				Severity:    cr.rule.Severity,
				StartOffset: start,
				EndOffset:   end,
				MatchedText: matchedText,
			})
		}
	}

	return findings, nil
}

// CalculateShannonEntropy measures the randomness of a byte string to detect high-entropy keys.
func CalculateShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	for _, r := range s {
		freq[r]++
	}

	total := float64(len(s))
	var entropy float64
	for _, count := range freq {
		p := count / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}
