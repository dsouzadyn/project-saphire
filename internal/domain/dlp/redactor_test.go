package dlp

import (
	"bytes"
	"testing"
)

func TestRedactorMasking(t *testing.T) {
	redactor := NewRedactor(StrategyCategoryTag)

	src := []byte("User key is AKIA1234567890ABCDEF and email is test@example.com.")
	findings := []Finding{
		{
			Category:    CategoryCloudSecret,
			StartOffset: 12,
			EndOffset:   32,
			MatchedText: "AKIA1234567890ABCDEF",
		},
		{
			Category:    CategoryPII,
			StartOffset: 46,
			EndOffset:   62,
			MatchedText: "test@example.com",
		},
	}

	redacted := redactor.Redact(src, findings)
	expected := "User key is [REDACTED_CLOUD_SECRET] and email is [REDACTED_PII]."

	if string(redacted) != expected {
		t.Fatalf("expected %q, got %q", expected, string(redacted))
	}
}

func TestRedactorStars(t *testing.T) {
	redactor := NewRedactor(StrategyStars)

	src := []byte("Secret: password123")
	findings := []Finding{
		{
			Category:    CategorySecret,
			StartOffset: 8,
			EndOffset:   19,
			MatchedText: "password123",
		},
	}

	redacted := redactor.Redact(src, findings)
	expected := "Secret: ***********"

	if string(redacted) != expected {
		t.Fatalf("expected %q, got %q", expected, string(redacted))
	}
}

func TestRedactorEmpty(t *testing.T) {
	redactor := NewRedactor(StrategyCategoryTag)
	src := []byte("clean text")
	if !bytes.Equal(redactor.Redact(src, nil), src) {
		t.Fatal("expected identical slice when findings is nil")
	}
}
