package config

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sapphire/internal/domain/dlp"
	"sapphire/internal/domain/license"
)

func TestConfigLoadAndBuild(t *testing.T) {
	yamlContent := `
version: "1.0"
policy:
  default_effect: "DENY"
  strict_mode: true
  tools:
    restricted_tool:
      allowed_roles: ["admin"]
      require_sanitize: true
      forbidden_arguments: ["drop"]
session:
  max_calls_per_session: 50
  max_tokens_per_session: 10000
`
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "test.yaml")
	if err := os.WriteFile(configPath, []byte(yamlContent), 0600); err != nil {
		t.Fatalf("failed writing test config: %v", err)
	}

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("failed loading config: %v", err)
	}

	pset := cfg.BuildPolicySet()
	if !pset.StrictMode {
		t.Fatal("expected strict mode true")
	}

	rule, ok := pset.ToolRules["restricted_tool"]
	if !ok {
		t.Fatal("expected restricted_tool rule to exist")
	}
	if len(rule.AllowedRoles) != 1 || rule.AllowedRoles[0] != "admin" {
		t.Fatalf("unexpected allowed roles: %v", rule.AllowedRoles)
	}

	budget := cfg.BuildBudget()
	if budget.MaxCalls != 50 || budget.MaxTokens != 10000 {
		t.Fatalf("unexpected budget limits: %+v", budget)
	}
}

func TestBuildScannerCustomRulesLicenseGating(t *testing.T) {
	yamlContent := `
version: "1.0"
dlp:
  disabled_rules:
    - "PII-002"
  custom_rules:
    - id: "FIN-001"
      name: "Internal Ledger Code"
      direction: "OUTBOUND"
      category: "SECRET"
      severity: "CRITICAL"
      pattern: "\\bLEDGER-[0-9]{6}\\b"
audit:
  output_path: "stderr"
  tamper_proof: true
`
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "dlp.yaml")
	if err := os.WriteFile(configPath, []byte(yamlContent), 0600); err != nil {
		t.Fatalf("failed writing config: %v", err)
	}

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("failed loading config: %v", err)
	}
	if !cfg.Audit.TamperProof {
		t.Fatal("expected audit.tamper_proof to be true")
	}

	// Community license must block custom DLP rules
	if _, err := cfg.BuildScanner(license.NewCommunityLicense()); err == nil {
		t.Fatal("expected Community license to reject custom DLP rules")
	}

	// Pro/Enterprise license with FeatureCustomDLP must succeed
	proLic := &license.License{
		Claims: license.Claims{
			CustomerID: "pro@acme.com",
			Tier:       license.TierPro,
			IssuedAt:   time.Now().Add(-time.Hour),
			ExpiresAt:  time.Now().Add(24 * time.Hour),
			Features:   []license.Feature{license.FeatureCustomDLP},
		},
	}
	scanner, err := cfg.BuildScanner(proLic)
	if err != nil {
		t.Fatalf("expected Pro license to allow custom DLP rules, got: %v", err)
	}

	// Disabled PII-002 should not match email, custom FIN-001 should match
	findings, err := scanner.Scan(context.Background(), []byte("user@acme.com LEDGER-998877"), dlp.DirectionOutbound)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "FIN-001" {
		t.Fatalf("expected only FIN-001 finding, got %+v", findings)
	}
}
