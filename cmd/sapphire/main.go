package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"sapphire/internal/application/proxy"
	domainAudit "sapphire/internal/domain/audit"
	"sapphire/internal/domain/dlp"
	"sapphire/internal/domain/license"
	"sapphire/internal/domain/policy"
	"sapphire/internal/domain/session"
	auditInfra "sapphire/internal/infrastructure/audit"
	configInfra "sapphire/internal/infrastructure/config"
	httpInfra "sapphire/internal/infrastructure/transport/http"
	stdioInfra "sapphire/internal/infrastructure/transport/stdio"
)

const communityMaxHTTPSessions = 5

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
			runServe(os.Args[2:])
			return
		case "verify-audit":
			runVerifyAudit(os.Args[2:])
			return
		}
	}

	// Default to stdio mode
	runStdio(os.Args[1:])
}

func runVerifyAudit(args []string) {
	if len(args) != 1 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(os.Stderr, "Usage: sapphire verify-audit <audit-log.jsonl>\n")
		os.Exit(1)
	}

	f, err := os.Open(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening audit log: %v\n", err)
		os.Exit(1)
	}
	defer f.Close()

	count, err := auditInfra.VerifyJSONLines(f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "AUDIT VERIFICATION FAILED: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("OK: verified %d tamper-proof audit records\n", count)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listenAddr := fs.String("listen", ":8080", "HTTP/SSE gateway listen address")
	upstreamURL := fs.String("upstream", "", "Upstream target MCP server URL (e.g. http://localhost:9090)")
	configPath := fs.String("config", "", "Path to sapphire.yaml configuration file")
	defaultRoles := fs.String("roles", "engineer", "Default comma-separated roles for unauthenticated callers")
	strictMode := fs.Bool("strict", false, "Enable strict policy enforcement (default deny)")
	trustHeaders := fs.Bool("trust-headers", false, "Trust X-Agent-ID and X-Agent-Roles headers (enable only behind an authenticating ingress/proxy)")
	auditOut := fs.String("audit", "", "Audit log destination override ('stderr', 'stdout', or file path)")
	licenseKey := fs.String("license", "", "Enterprise license token string (or env SAPPHIRE_LICENSE_KEY)")
	_ = fs.Parse(args)

	if *upstreamURL == "" {
		fmt.Fprintf(os.Stderr, "Error: --upstream is required for serve mode\n")
		fmt.Fprintf(os.Stderr, "Usage: sapphire serve --upstream http://localhost:9090 [flags]\n")
		os.Exit(1)
	}

	cfg, err := configInfra.Load(*configPath)
	if err != nil {
		slog.Error("failed loading configuration", "error", err)
		os.Exit(1)
	}
	if *strictMode {
		cfg.Policy.StrictMode = true
	}
	if *auditOut != "" {
		cfg.Audit.OutputPath = *auditOut
	}
	if *licenseKey != "" {
		cfg.License.Key = *licenseKey
	}

	lic, err := cfg.LoadLicense()
	if err != nil {
		slog.Error("license verification failed", "error", err)
		os.Exit(1)
	}

	var serverOpts []httpInfra.Option
	if err := lic.CheckFeature(license.FeatureHTTPGateway, time.Now()); err != nil {
		slog.Warn("Running Sapphire HTTP/SSE gateway in Community evaluation mode (max 5 concurrent SSE sessions). Configure SAPPHIRE_LICENSE_KEY for unlimited concurrency.")
		serverOpts = append(serverOpts, httpInfra.WithMaxSessions(communityMaxHTTPSessions))
	} else {
		slog.Info("Licensed HTTP/SSE gateway activated", "customer", lic.Claims.CustomerID, "tier", lic.Claims.Tier, "expires", lic.Claims.ExpiresAt.Format("2006-01-02"))
	}

	sink, err := buildAuditSink(cfg, lic)
	if err != nil {
		slog.Error("failed initializing audit sink", "error", err)
		os.Exit(1)
	}
	defer sink.Close()

	policySet := cfg.BuildPolicySet()
	scanner, err := cfg.BuildScanner(lic)
	if err != nil {
		slog.Error("failed initializing DLP scanner", "error", err)
		os.Exit(1)
	}
	redactor := dlp.NewRedactor(dlp.StrategyCategoryTag)
	pipeline := proxy.NewPipeline(policySet, scanner, redactor, sink)

	roles := parseRoles(*defaultRoles)

	sessionFactory := func(clientSessionID string, r *http.Request) *session.Session {
		callerAgent := fmt.Sprintf("agent-http-%s", clientSessionID)
		callerRoles := roles
		if *trustHeaders {
			if hAgent := strings.TrimSpace(r.Header.Get("X-Agent-ID")); hAgent != "" {
				callerAgent = hAgent
			}
			if hRoles := strings.TrimSpace(r.Header.Get("X-Agent-Roles")); hRoles != "" {
				callerRoles = parseRoles(hRoles)
			}
		}

		return session.NewSession(
			clientSessionID,
			policy.Subject{
				AgentID: callerAgent,
				Roles:   callerRoles,
			},
			cfg.BuildBudget(),
			cfg.Session.LoopWindow,
			cfg.Session.LoopMaxRepetition,
		)
	}

	srv, err := httpInfra.NewServer(*listenAddr, *upstreamURL, pipeline, sessionFactory, serverOpts...)
	if err != nil {
		slog.Error("failed initializing HTTP/SSE server", "error", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	go func() {
		slog.Info("starting Sapphire MCP HTTP/SSE gateway", "listen", *listenAddr, "upstream", *upstreamURL)
		if err := srv.Start(); err != nil && err != http.ErrServerClosed {
			slog.Error("gateway server error", "error", err)
			cancel()
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down Sapphire gateway...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
}

func runStdio(args []string) {
	fs := flag.NewFlagSet("stdio", flag.ExitOnError)
	configPath := fs.String("config", "", "Path to sapphire.yaml configuration file")
	agentID := fs.String("agent", "agent-default", "Agent identity identifier")
	rolesFlag := fs.String("roles", "engineer", "Comma-separated list of roles assigned to the agent")
	strictMode := fs.Bool("strict", false, "Enable strict policy enforcement (default deny)")
	auditOut := fs.String("audit", "", "Audit log destination override ('stderr', 'stdout', or file path)")
	licenseKey := fs.String("license", "", "Enterprise license token string (or env SAPPHIRE_LICENSE_KEY)")
	// Check if first arg is "stdio" keyword, skip if so
	if len(args) > 0 && args[0] == "stdio" {
		args = args[1:]
	}
	_ = fs.Parse(args)

	upstreamArgs := fs.Args()
	if len(upstreamArgs) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: sapphire [stdio] [flags] -- <upstream-mcp-command> [args...]\n")
		fmt.Fprintf(os.Stderr, "       sapphire serve --upstream http://localhost:9090 [flags]\n")
		os.Exit(1)
	}

	cfg, err := configInfra.Load(*configPath)
	if err != nil {
		slog.Error("failed loading configuration", "error", err)
		os.Exit(1)
	}
	if *strictMode {
		cfg.Policy.StrictMode = true
	}
	if *auditOut != "" {
		cfg.Audit.OutputPath = *auditOut
	}
	if *licenseKey != "" {
		cfg.License.Key = *licenseKey
	}

	lic, err := cfg.LoadLicense()
	if err != nil {
		slog.Error("license verification failed", "error", err)
		os.Exit(1)
	}
	if lic.Claims.Tier != license.TierCommunity {
		slog.Info("Enterprise license activated", "customer", lic.Claims.CustomerID, "tier", lic.Claims.Tier, "expires", lic.Claims.ExpiresAt.Format("2006-01-02"))
	}

	sink, err := buildAuditSink(cfg, lic)
	if err != nil {
		slog.Error("failed initializing audit sink", "error", err)
		os.Exit(1)
	}
	defer sink.Close()
	policySet := cfg.BuildPolicySet()
	scanner, err := cfg.BuildScanner(lic)
	if err != nil {
		slog.Error("failed initializing DLP scanner", "error", err)
		os.Exit(1)
	}
	redactor := dlp.NewRedactor(dlp.StrategyCategoryTag)
	pipeline := proxy.NewPipeline(policySet, scanner, redactor, sink)

	roles := parseRoles(*rolesFlag)
	subject := policy.Subject{
		AgentID: *agentID,
		Roles:   roles,
	}

	sess := session.NewSession(
		fmt.Sprintf("sess-%d", os.Getpid()),
		subject,
		cfg.BuildBudget(),
		cfg.Session.LoopWindow,
		cfg.Session.LoopMaxRepetition,
	)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	cmd := upstreamArgs[0]
	cmdArgs := upstreamArgs[1:]

	serverProxy := stdioInfra.NewServerProxy(pipeline, sess, cmd, cmdArgs...)
	if err := serverProxy.Run(ctx, os.Stdin, os.Stdout); err != nil {
		if ctx.Err() == nil {
			slog.Error("upstream proxy terminated with error", "error", err)
			os.Exit(1)
		}
	}
}

func parseRoles(s string) []string {
	parts := strings.Split(s, ",")
	res := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			res = append(res, trimmed)
		}
	}
	return res
}

func buildAuditSink(cfg *configInfra.Config, lic *license.License) (domainAudit.Sink, error) {
	var primarySink domainAudit.Sink
	var auditWriter io.Writer = os.Stderr
	switch cfg.Audit.OutputPath {
	case "stdout":
		auditWriter = os.Stdout
	case "stderr", "":
		auditWriter = os.Stderr
	default:
		f, err := os.OpenFile(cfg.Audit.OutputPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return nil, fmt.Errorf("failed opening audit log file: %w", err)
		}
		primarySink = fileSinkWrapper{JSONLineSink: auditInfra.NewJSONLineSink(f), file: f}
	}
	if primarySink == nil {
		primarySink = nopCloserSinkWrapper{JSONLineSink: auditInfra.NewJSONLineSink(auditWriter)}
	}

	sink := primarySink
	if cfg.Audit.Webhook != nil && cfg.Audit.Webhook.Endpoint != "" {
		if err := lic.CheckFeature(license.FeatureSIEMExport, time.Now()); err != nil {
			return nil, fmt.Errorf("SIEM webhook export blocked: %w", err)
		}
		webhookSink := auditInfra.NewWebhookSink(*cfg.Audit.Webhook)
		sink = auditInfra.NewMultiSink(primarySink, webhookSink)
	}

	if cfg.Audit.TamperProof {
		if err := lic.CheckFeature(license.FeatureComplianceAudit, time.Now()); err != nil {
			return nil, fmt.Errorf("tamper-proof hash-chained audit logs blocked: %w", err)
		}
		sink = auditInfra.NewHashChainSink(sink)
	}

	return sink, nil
}

type fileSinkWrapper struct {
	*auditInfra.JSONLineSink
	file *os.File
}

func (w fileSinkWrapper) Close() error {
	_ = w.JSONLineSink.Close()
	return w.file.Close()
}

type nopCloserSinkWrapper struct {
	*auditInfra.JSONLineSink
}

func (w nopCloserSinkWrapper) Close() error {
	return w.JSONLineSink.Close()
}
