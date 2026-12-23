package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"crypto/ed25519"
	"encoding/base64"
	"gopkg.in/yaml.v3"

	"sapphire/internal/domain/dlp"
	"sapphire/internal/domain/license"
	"sapphire/internal/domain/policy"
	"sapphire/internal/domain/session"
	auditInfra "sapphire/internal/infrastructure/audit"
	dlpInfra "sapphire/internal/infrastructure/dlp"
)

// Config defines the top-level configuration format for Sapphire.
type Config struct {
	Version string        `yaml:"version"`
	License LicenseConfig `yaml:"license"`
	Policy  PolicyConfig  `yaml:"policy"`
	DLP     DLPConfig     `yaml:"dlp"`
	Session SessionConfig `yaml:"session"`
	Audit   AuditConfig   `yaml:"audit"`
}

type DLPConfig struct {
	DisabledRules []string        `yaml:"disabled_rules"`
	CustomRules   []DLPRuleConfig `yaml:"custom_rules"`
}

type DLPRuleConfig struct {
	ID          string `yaml:"id"`
	Name        string `yaml:"name"`
	Direction   string `yaml:"direction"` // "INBOUND" or "OUTBOUND" (default "OUTBOUND")
	Category    string `yaml:"category"`  // e.g. "SECRET", "API_KEY", "PII", "CLOUD_SECRET", "PROMPT_INJECTION"
	Severity    string `yaml:"severity"`  // "LOW", "MEDIUM", "HIGH", "CRITICAL"
	Description string `yaml:"description"`
	Pattern     string `yaml:"pattern"`
	Enabled     *bool  `yaml:"enabled"`
}

type LicenseConfig struct {
	Key       string `yaml:"key"`        // License token (or env SAPPHIRE_LICENSE_KEY)
	PublicKey string `yaml:"public_key"` // Optional override for vendor public key
}

type PolicyConfig struct {
	DefaultEffect          string                 `yaml:"default_effect"` // "ALLOW" or "DENY"
	StrictMode             bool                   `yaml:"strict_mode"`
	GlobalMaxArgumentBytes int                    `yaml:"global_max_argument_bytes"`
	Tools                  map[string]ToolConfig  `yaml:"tools"`
}

type ToolConfig struct {
	AllowedRoles       []string `yaml:"allowed_roles"`
	DeniedRoles        []string `yaml:"denied_roles"`
	RequireSanitize    bool     `yaml:"require_sanitize"`
	MaxArgumentBytes   int      `yaml:"max_argument_bytes"`
	ForbiddenArguments []string `yaml:"forbidden_arguments"`
	Enabled            *bool    `yaml:"enabled"`
}

type SessionConfig struct {
	MaxCallsPerSession  int64         `yaml:"max_calls_per_session"`
	MaxTokensPerSession int64         `yaml:"max_tokens_per_session"`
	LoopWindow          time.Duration `yaml:"loop_window"`
	LoopMaxRepetition   int           `yaml:"loop_max_repetition"`
}

type AuditConfig struct {
	OutputPath  string                    `yaml:"output_path"`  // "stdout", "stderr", or file path
	TamperProof bool                      `yaml:"tamper_proof"` // Enable SHA-256 hash-chained audit logs (Enterprise)
	Webhook     *auditInfra.WebhookConfig `yaml:"webhook,omitempty"`
}

// DefaultConfig returns safe enterprise baseline configuration.
func DefaultConfig() *Config {
	return &Config{
		Version: "1.0",
		Policy: PolicyConfig{
			DefaultEffect:          "ALLOW",
			StrictMode:             false,
			GlobalMaxArgumentBytes: 1024 * 1024, // 1MB
			Tools:                  make(map[string]ToolConfig),
		},
		Session: SessionConfig{
			MaxCallsPerSession:  1000,
			MaxTokensPerSession: 100000,
			LoopWindow:          15 * time.Second,
			LoopMaxRepetition:   4,
		},
		Audit: AuditConfig{
			OutputPath: "stderr",
		},
	}
}

// Load reads and parses a YAML configuration file.
func Load(path string) (*Config, error) {
	if path == "" {
		return DefaultConfig(), nil
	}

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("failed reading config file: %w", err)
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed parsing YAML config: %w", err)
	}

	return cfg, nil
}

// BuildPolicySet converts configuration into domain PolicySet aggregate.
func (c *Config) BuildPolicySet() *policy.PolicySet {
	defaultEffect := policy.EffectAllow
	if strings.ToUpper(c.Policy.DefaultEffect) == "DENY" {
		defaultEffect = policy.EffectDeny
	}

	pset := policy.NewPolicySet(c.Version, defaultEffect)
	pset.StrictMode = c.Policy.StrictMode
	pset.GlobalMaxArgumentBytes = c.Policy.GlobalMaxArgumentBytes

	for name, tc := range c.Policy.Tools {
		enabled := true
		if tc.Enabled != nil {
			enabled = *tc.Enabled
		}

		pset.AddToolRule(policy.ToolRule{
			ToolName:           name,
			AllowedRoles:       tc.AllowedRoles,
			DeniedRoles:        tc.DeniedRoles,
			RequireSanitize:    tc.RequireSanitize,
			MaxArgumentBytes:   tc.MaxArgumentBytes,
			ForbiddenArguments: tc.ForbiddenArguments,
			Enabled:            enabled,
		})
	}

	return pset
}

// BuildBudget converts session config to domain Budget value object.
func (c *Config) BuildBudget() session.Budget {
	return session.Budget{
		MaxCalls:  c.Session.MaxCallsPerSession,
		MaxTokens: c.Session.MaxTokensPerSession,
	}
}

// LoadLicense extracts and verifies the license key configured in YAML or env SAPPHIRE_LICENSE_KEY.
func (c *Config) LoadLicense() (*license.License, error) {
	key := c.License.Key
	if key == "" {
		key = os.Getenv("SAPPHIRE_LICENSE_KEY")
	}

	var pubKey ed25519.PublicKey
	if c.License.PublicKey != "" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.License.PublicKey))
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid license public key configuration: %w", err)
		}
		pubKey = ed25519.PublicKey(b)
	}

	return license.Verify(key, pubKey)
}

// BuildScanner constructs the DLP scanner, applying disabled built-in rules and
// license-gated custom YAML DLP rules.
func (c *Config) BuildScanner(lic *license.License) (*dlpInfra.RegexScanner, error) {
	scanner := dlpInfra.NewRegexScanner()

	for _, id := range c.DLP.DisabledRules {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			scanner.DisableRule(trimmed)
		}
	}

	if len(c.DLP.CustomRules) > 0 {
		if lic == nil {
			lic = license.NewCommunityLicense()
		}
		if err := lic.CheckFeature(license.FeatureCustomDLP, time.Now()); err != nil {
			return nil, fmt.Errorf("custom DLP rules blocked: %w", err)
		}

		for i, rc := range c.DLP.CustomRules {
			enabled := true
			if rc.Enabled != nil {
				enabled = *rc.Enabled
			}
			id := strings.TrimSpace(rc.ID)
			if id == "" {
				id = fmt.Sprintf("CUSTOM-%03d", i+1)
			}
			name := strings.TrimSpace(rc.Name)
			if name == "" {
				name = id
			}

			direction := dlp.DirectionOutbound
			if strings.EqualFold(strings.TrimSpace(rc.Direction), "INBOUND") {
				direction = dlp.DirectionInbound
			}

			category := dlp.CategorySecret
			if cat := strings.ToUpper(strings.TrimSpace(rc.Category)); cat != "" {
				category = dlp.Category(cat)
			}

			severity := dlp.SeverityHigh
			if sev := strings.ToUpper(strings.TrimSpace(rc.Severity)); sev != "" {
				severity = dlp.Severity(sev)
			}

			rule := dlp.Rule{
				ID:          id,
				Name:        name,
				Category:    category,
				Severity:    severity,
				Description: rc.Description,
				Enabled:     enabled,
			}
			if err := scanner.AddRule(direction, rule, rc.Pattern); err != nil {
				return nil, err
			}
		}
	}

	return scanner, nil
}
