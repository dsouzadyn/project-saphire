package dlp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// Strategy specifies the method of replacing sensitive data.
type Strategy string

const (
	StrategyCategoryTag Strategy = "CATEGORY_TAG" // e.g. [REDACTED_API_KEY]
	StrategyStars       Strategy = "STARS"        // e.g. **********
	StrategyHash        Strategy = "HASH"         // e.g. [HASH:a1b2c3...]
)

// Redactor handles the replacement of sensitive findings in raw byte slices.
type Redactor struct {
	defaultStrategy Strategy
}

// NewRedactor creates a redactor with the specified default strategy.
func NewRedactor(strategy Strategy) *Redactor {
	if strategy == "" {
		strategy = StrategyCategoryTag
	}
	return &Redactor{defaultStrategy: strategy}
}

// GenerateReplacement determines replacement text for a finding given the strategy.
func (r *Redactor) GenerateReplacement(finding Finding, strategy Strategy) string {
	if strategy == "" {
		strategy = r.defaultStrategy
	}

	switch strategy {
	case StrategyStars:
		length := finding.SpanLength()
		if length <= 0 {
			length = 8
		}
		b := make([]byte, length)
		for i := range b {
			b[i] = '*'
		}
		return string(b)

	case StrategyHash:
		h := sha256.Sum256([]byte(finding.MatchedText))
		return fmt.Sprintf("[HASH:%s]", hex.EncodeToString(h[:8]))

	case StrategyCategoryTag:
		fallthrough
	default:
		return fmt.Sprintf("[REDACTED_%s]", finding.Category)
	}
}

// Redact replaces spans defined by findings in src with their replacements.
// Findings are sorted by StartOffset; overlapping or out-of-bounds findings are handled safely.
func (r *Redactor) Redact(src []byte, findings []Finding) []byte {
	if len(src) == 0 || len(findings) == 0 {
		return src
	}

	// Sort findings by StartOffset ascending
	sorted := make([]Finding, len(findings))
	copy(sorted, findings)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].StartOffset < sorted[j].StartOffset
	})

	var buf bytes.Buffer
	// Estimate capacity: original size + 32 bytes per finding
	buf.Grow(len(src) + (len(findings) * 32))

	cursor := 0
	srcLen := len(src)

	for _, f := range sorted {
		if f.StartOffset < cursor || f.StartOffset > srcLen || f.EndOffset > srcLen || f.StartOffset > f.EndOffset {
			// Skip overlapping or invalid offsets
			continue
		}

		// Append clean segment up to finding start
		buf.Write(src[cursor:f.StartOffset])

		// Append replacement
		replacement := f.Replacement
		if replacement == "" {
			replacement = r.GenerateReplacement(f, r.defaultStrategy)
		}
		buf.WriteString(replacement)

		cursor = f.EndOffset
	}

	// Append remaining clean tail
	if cursor < srcLen {
		buf.Write(src[cursor:])
	}

	return buf.Bytes()
}
