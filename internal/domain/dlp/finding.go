package dlp

// Severity classifies the risk level of a detected finding.
type Severity string

const (
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Category classifies the type of sensitive data detected.
type Category string

const (
	CategorySecret             Category = "SECRET"
	CategoryAPIKey             Category = "API_KEY"
	CategoryCloudSecret        Category = "CLOUD_SECRET"
	CategoryPrivateKey         Category = "PRIVATE_KEY"
	CategoryPII                Category = "PII"
	CategoryCreditCard         Category = "CREDIT_CARD"
	CategoryInternalCredential Category = "INTERNAL_CREDENTIAL"
	CategoryPromptInjection    Category = "PROMPT_INJECTION"
	CategoryCommandInjection   Category = "COMMAND_INJECTION"
	CategoryPathTraversal      Category = "PATH_TRAVERSAL"
)

// Finding represents an individual sensitive item detected in a payload.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	RuleName    string   `json:"rule_name"`
	Category    Category `json:"category"`
	Severity    Severity `json:"severity"`
	StartOffset int      `json:"start_offset"`
	EndOffset   int      `json:"end_offset"`
	MatchedText string   `json:"-"` // Never serialized in logs or external responses
	Replacement string   `json:"replacement"`
}

// SpanLength returns the byte length of the matched span.
func (f Finding) SpanLength() int {
	return f.EndOffset - f.StartOffset
}
