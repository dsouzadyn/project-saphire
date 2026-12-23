package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sapphire/internal/domain/license"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "init-keys":
		runInitKeys(os.Args[2:])
	case "issue":
		runIssue(os.Args[2:])
	case "inspect":
		runInspect(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage: sapphire-keygen <command> [flags]\n\n")
	fmt.Fprintf(os.Stderr, "Commands:\n")
	fmt.Fprintf(os.Stderr, "  init-keys    Generate new Ed25519 master root keypair\n")
	fmt.Fprintf(os.Stderr, "  issue        Mint a cryptographically signed license token\n")
	fmt.Fprintf(os.Stderr, "  inspect      Verify and inspect an existing license token\n")
}

func runInitKeys(args []string) {
	fs := flag.NewFlagSet("init-keys", flag.ExitOnError)
	outDir := fs.String("out", ".", "Directory where key files will be written")
	_ = fs.Parse(args)

	pub, priv, err := license.GenerateKeyPair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	pubB64 := base64.StdEncoding.EncodeToString(pub)
	privB64 := base64.StdEncoding.EncodeToString(priv)

	if err := os.MkdirAll(*outDir, 0700); err != nil {
		fmt.Fprintf(os.Stderr, "Failed creating dir: %v\n", err)
		os.Exit(1)
	}

	pubPath := filepath.Join(*outDir, "sapphire_root.pub")
	privPath := filepath.Join(*outDir, "sapphire_root.priv")

	if err := os.WriteFile(pubPath, []byte(pubB64), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Failed writing pub key: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(privPath, []byte(privB64), 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Failed writing priv key: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Generated Ed25519 master keys:\n")
	fmt.Printf("  Public key:  %s\n", pubPath)
	fmt.Printf("  Private key: %s\n", privPath)
	fmt.Printf("\nRoot Public Key (embed in gateway or config):\n%s\n", pubB64)
}

func runIssue(args []string) {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	customer := fs.String("customer", "", "Customer / organization identifier (e.g. acme-corp)")
	tierFlag := fs.String("tier", "ENTERPRISE", "Subscription tier (PRO, ENTERPRISE)")
	days := fs.Int("days", 365, "Validity duration in days")
	featuresFlag := fs.String("features", "http_gateway,siem_export,custom_dlp,compliance_audit,unlimited_seats", "Comma-separated feature list")
	keyPath := fs.String("key", "", "Path to sapphire_root.priv private key file")
	_ = fs.Parse(args)

	if *customer == "" || *keyPath == "" {
		fmt.Fprintf(os.Stderr, "Error: --customer and --key are required\n")
		os.Exit(1)
	}

	privBytesRaw, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading private key: %v\n", err)
		os.Exit(1)
	}
	privKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(privBytesRaw)))
	if err != nil || len(privKey) != ed25519.PrivateKeySize {
		fmt.Fprintf(os.Stderr, "Invalid private key encoding or length\n")
		os.Exit(1)
	}

	featureStrings := strings.Split(*featuresFlag, ",")
	features := make([]license.Feature, 0, len(featureStrings))
	for _, f := range featureStrings {
		trimmed := strings.TrimSpace(f)
		if trimmed != "" {
			features = append(features, license.Feature(trimmed))
		}
	}

	now := time.Now().UTC()
	claims := license.Claims{
		CustomerID: *customer,
		Tier:       license.Tier(strings.ToUpper(*tierFlag)),
		IssuedAt:   now,
		ExpiresAt:  now.Add(time.Duration(*days) * 24 * time.Hour),
		Features:   features,
	}

	token, err := license.Sign(claims, ed25519.PrivateKey(privKey))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed signing license: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(token)
}

func runInspect(args []string) {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	token := fs.String("token", "", "License token string")
	keyPath := fs.String("key", "", "Path to sapphire_root.pub public key file")
	_ = fs.Parse(args)

	if *token == "" || *keyPath == "" {
		fmt.Fprintf(os.Stderr, "Error: --token and --key are required\n")
		os.Exit(1)
	}

	pubBytesRaw, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading public key: %v\n", err)
		os.Exit(1)
	}
	pubKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pubBytesRaw)))
	if err != nil || len(pubKey) != ed25519.PublicKeySize {
		fmt.Fprintf(os.Stderr, "Invalid public key encoding or length\n")
		os.Exit(1)
	}

	lic, err := license.Verify(*token, ed25519.PublicKey(pubKey))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Verification FAILED: %v\n", err)
		os.Exit(1)
	}

	out, _ := json.MarshalIndent(lic.Claims, "", "  ")
	fmt.Printf("License Signature: VALID\n")
	fmt.Printf("Is Expired:        %v\n\n", lic.IsExpired(time.Now()))
	fmt.Println(string(out))
}
