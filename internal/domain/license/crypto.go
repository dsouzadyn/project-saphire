package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	TokenPrefix               = "SAPPHIRE"
	DefaultVendorPublicKeyB64 = "C6pcQxU7bcNytPXxIn41qFVoqcE9QZATdHHRQSUvupA="
)

// DefaultPublicKey returns the compiled-in vendor root public key.
func DefaultPublicKey() ed25519.PublicKey {
	b, _ := base64.StdEncoding.DecodeString(DefaultVendorPublicKeyB64)
	return ed25519.PublicKey(b)
}

// GenerateKeyPair generates a new Ed25519 keypair for license issuance.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed generating Ed25519 keypair: %w", err)
	}
	return pub, priv, nil
}

// Sign serializes claims, signs them with an Ed25519 private key, and returns a token string.
func Sign(claims Claims, privateKey ed25519.PrivateKey) (string, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return "", errors.New("invalid private key size")
	}

	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("failed serializing claims: %w", err)
	}

	sig := ed25519.Sign(privateKey, claimsBytes)

	payloadB64 := base64.RawURLEncoding.EncodeToString(claimsBytes)
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return fmt.Sprintf("%s.%s.%s", TokenPrefix, payloadB64, sigB64), nil
}

// Verify decodes a token, validates its cryptographic signature, and unmarshals the claims.
func Verify(token string, publicKey ed25519.PublicKey) (*License, error) {
	if token == "" {
		return NewCommunityLicense(), nil
	}
	if len(publicKey) == 0 {
		publicKey = DefaultPublicKey()
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key size")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed license token format: expected 3 dot-separated segments")
	}

	if parts[0] != TokenPrefix {
		return nil, fmt.Errorf("invalid license token prefix %q: expected %q", parts[0], TokenPrefix)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed decoding license payload: %w", err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("failed decoding license signature: %w", err)
	}

	if !ed25519.Verify(publicKey, payloadBytes, sigBytes) {
		return nil, errors.New("invalid license signature: token has been tampered with or signed with an unknown key")
	}

	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("failed unmarshaling license claims: %w", err)
	}

	return &License{
		Claims: claims,
		Raw:    token,
	}, nil
}
