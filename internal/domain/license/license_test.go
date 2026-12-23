package license

import (
	"strings"
	"testing"
	"time"
)

func TestSignAndVerifyValid(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed generating keypair: %v", err)
	}

	claims := Claims{
		CustomerID: "enterprise-acme",
		Tier:       TierEnterprise,
		IssuedAt:   time.Now().Add(-1 * time.Hour),
		ExpiresAt:  time.Now().Add(365 * 24 * time.Hour),
		Features:   []Feature{FeatureHTTPGateway, FeatureSIEMExport},
	}

	token, err := Sign(claims, priv)
	if err != nil {
		t.Fatalf("failed signing claims: %v", err)
	}

	lic, err := Verify(token, pub)
	if err != nil {
		t.Fatalf("failed verifying token: %v", err)
	}

	if lic.Claims.CustomerID != "enterprise-acme" {
		t.Fatalf("unexpected customer ID: %s", lic.Claims.CustomerID)
	}
	if !lic.HasFeature(FeatureHTTPGateway) {
		t.Fatal("expected license to have FeatureHTTPGateway")
	}
	if lic.IsExpired(time.Now()) {
		t.Fatal("expected license not to be expired")
	}
}

func TestTamperedTokenRejection(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed generating keypair: %v", err)
	}

	claims := Claims{
		CustomerID: "user-1",
		Tier:       TierPro,
		ExpiresAt:  time.Now().Add(24 * time.Hour),
	}

	token, err := Sign(claims, priv)
	if err != nil {
		t.Fatalf("failed signing: %v", err)
	}

	// Tamper with middle payload segment
	parts := strings.Split(token, ".")
	tampered := parts[0] + ".e30" + "." + parts[2] // replace payload with empty json "{}"

	_, err = Verify(tampered, pub)
	if err == nil {
		t.Fatal("expected verification failure for tampered token")
	}
}

func TestExpiredLicense(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed keypair: %v", err)
	}

	claims := Claims{
		CustomerID: "expired-user",
		Tier:       TierEnterprise,
		ExpiresAt:  time.Now().Add(-1 * time.Hour), // expired in past
	}

	token, _ := Sign(claims, priv)
	lic, err := Verify(token, pub)
	if err != nil {
		t.Fatalf("token verification failed: %v", err)
	}

	if !lic.IsExpired(time.Now()) {
		t.Fatal("expected license to be reported as expired")
	}

	if err := lic.CheckFeature(FeatureHTTPGateway, time.Now()); err == nil {
		t.Fatal("expected error checking feature on expired license")
	}
}

func TestCommunityLicenseDefaults(t *testing.T) {
	lic, err := Verify("", nil)
	if err != nil {
		t.Fatalf("empty token should return community license: %v", err)
	}

	if lic.Claims.Tier != TierCommunity {
		t.Fatalf("expected Community tier, got: %s", lic.Claims.Tier)
	}

	if err := lic.CheckFeature(FeatureHTTPGateway, time.Now()); err == nil {
		t.Fatal("community license should not authorize enterprise HTTP gateway feature")
	}
}
