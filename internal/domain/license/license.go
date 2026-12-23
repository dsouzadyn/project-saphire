package license

import (
	"fmt"
	"time"
)

// Tier identifies the subscription level.
type Tier string

const (
	TierCommunity  Tier = "COMMUNITY"
	TierPro        Tier = "PRO"
	TierEnterprise Tier = "ENTERPRISE"
)

// Feature identifies an enterprise-gated capability.
type Feature string

const (
	FeatureHTTPGateway     Feature = "http_gateway"
	FeatureSIEMExport      Feature = "siem_export"
	FeatureCustomDLP       Feature = "custom_dlp"
	FeatureComplianceAudit Feature = "compliance_audit"
	FeatureUnlimited       Feature = "unlimited_seats"
)

// Claims contains the payload encoded in a signed license token.
type Claims struct {
	CustomerID string    `json:"customer_id"`
	Tier       Tier      `json:"tier"`
	IssuedAt   time.Time `json:"issued_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Features   []Feature `json:"features"`
}

// License encapsulates validated claims and provides permission checks.
type License struct {
	Claims Claims
	Raw    string
}

// NewCommunityLicense returns default community claims with basic features.
func NewCommunityLicense() *License {
	return &License{
		Claims: Claims{
			CustomerID: "community",
			Tier:       TierCommunity,
			IssuedAt:   time.Unix(0, 0),
			ExpiresAt:  time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC),
			Features:   []Feature{},
		},
		Raw: "COMMUNITY",
	}
}

// IsExpired checks if the license has passed its expiration time.
func (l *License) IsExpired(now time.Time) bool {
	if l.Claims.ExpiresAt.IsZero() {
		return false
	}
	return now.After(l.Claims.ExpiresAt)
}

// HasFeature returns true if the license explicitly includes the feature.
func (l *License) HasFeature(feature Feature) bool {
	// Enterprise tier unlocks all features by default
	if l.Claims.Tier == TierEnterprise {
		return true
	}
	for _, f := range l.Claims.Features {
		if f == feature {
			return true
		}
	}
	return false
}

// CheckFeature verifies feature access and returns an error if unauthorized.
func (l *License) CheckFeature(feature Feature, now time.Time) error {
	if l.IsExpired(now) {
		return fmt.Errorf("license for customer %q expired on %s", l.Claims.CustomerID, l.Claims.ExpiresAt.Format(time.RFC3339))
	}
	if !l.HasFeature(feature) {
		return fmt.Errorf("feature %q requires an active Enterprise license (current tier: %s)", feature, l.Claims.Tier)
	}
	return nil
}
