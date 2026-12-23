package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"sapphire/internal/domain/audit"
	"sapphire/internal/domain/dlp"
	"sapphire/internal/domain/mcp"
	"sapphire/internal/domain/policy"
	"sapphire/internal/domain/session"
)

// Action defines the gateway's decision for message routing.
type Action string

const (
	ActionForward        Action = "FORWARD"
	ActionBlockWithError Action = "BLOCK_WITH_ERROR"
)

// InboundResult encapsulates the outcome of inspecting a client request.
type InboundResult struct {
	Action          Action
	Payload         []byte
	ErrorResponse   *mcp.Message
	ToolName        string
	Findings        []dlp.Finding
	AuditRecord     audit.AuditRecord
}

// OutboundResult encapsulates the outcome of inspecting a server response.
type OutboundResult struct {
	Action        Action
	Payload       []byte
	ErrorResponse *mcp.Message
	Findings      []dlp.Finding
	AuditRecord   audit.AuditRecord
}

// Pipeline orchestrates the inspection, policy evaluation, DLP redaction, and auditing.
type Pipeline struct {
	policySet *policy.PolicySet
	scanner   dlp.Scanner
	redactor  *dlp.Redactor
	sink      audit.Sink
}

// NewPipeline constructs an initialized Application Gateway Pipeline.
func NewPipeline(
	policySet *policy.PolicySet,
	scanner dlp.Scanner,
	redactor *dlp.Redactor,
	sink audit.Sink,
) *Pipeline {
	if redactor == nil {
		redactor = dlp.NewRedactor(dlp.StrategyCategoryTag)
	}
	return &Pipeline{
		policySet: policySet,
		scanner:   scanner,
		redactor:  redactor,
		sink:      sink,
	}
}

func generateID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// InspectInbound evaluates a raw message sent from an AI agent to an MCP server.
func (p *Pipeline) InspectInbound(
	ctx context.Context,
	sess *session.Session,
	rawPayload []byte,
) (*InboundResult, error) {
	start := time.Now()
	recID := generateID()

	var msg mcp.Message
	if err := json.Unmarshal(rawPayload, &msg); err != nil {
		// Framing error - client sent invalid JSON
		errResp := &mcp.Message{
			JSONRPC: "2.0",
			Error:   mcp.NewError(mcp.CodeParseError, "Invalid JSON-RPC format", nil),
		}
		resBytes, _ := json.Marshal(errResp)
		return &InboundResult{
			Action:        ActionBlockWithError,
			Payload:       resBytes,
			ErrorResponse: errResp,
		}, nil
	}

	auditRec := audit.AuditRecord{
		ID:               recID,
		Timestamp:        start.UTC(),
		SessionID:        sess.ID,
		AgentID:          sess.Subject.AgentID,
		Roles:            sess.Subject.Roles,
		Direction:        audit.DirectionInbound,
		Method:           msg.Method,
		Decision:         policy.EffectAllow,
		PayloadSizeBytes: len(rawPayload),
	}

	// If not a tools/call request, allow through (e.g. initialize, ping, tools/list)
	if msg.Method != mcp.MethodToolsCall {
		auditRec.LatencyMicros = time.Since(start).Microseconds()
		_ = p.emitAudit(ctx, auditRec)
		return &InboundResult{
			Action:      ActionForward,
			Payload:     rawPayload,
			AuditRecord: auditRec,
		}, nil
	}

	// Parse tools/call parameters
	toolParams, err := msg.ParseToolCallParams()
	if err != nil {
		errResp := &mcp.Message{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   mcp.NewError(mcp.CodeInvalidParams, err.Error(), nil),
		}
		resBytes, _ := json.Marshal(errResp)
		auditRec.Decision = policy.EffectDeny
		auditRec.Error = err.Error()
		auditRec.LatencyMicros = time.Since(start).Microseconds()
		_ = p.emitAudit(ctx, auditRec)
		return &InboundResult{
			Action:        ActionBlockWithError,
			Payload:       resBytes,
			ErrorResponse: errResp,
			AuditRecord:   auditRec,
		}, nil
	}

	auditRec.ToolName = toolParams.Name

	// 1. Session & Loop Detection & Budget Check
	ok, loopOrBudgetReason := sess.RecordToolCall(toolParams.Name, toolParams.Arguments, start)
	if !ok {
		auditRec.Decision = policy.EffectDeny
		auditRec.Violations = []string{loopOrBudgetReason}
		auditRec.Error = loopOrBudgetReason
		auditRec.LatencyMicros = time.Since(start).Microseconds()
		_ = p.emitAudit(ctx, auditRec)

		errResp := &mcp.Message{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   mcp.NewLoopDetectedError(toolParams.Name, loopOrBudgetReason),
		}
		resBytes, _ := json.Marshal(errResp)
		return &InboundResult{
			Action:        ActionBlockWithError,
			Payload:       resBytes,
			ErrorResponse: errResp,
			ToolName:      toolParams.Name,
			AuditRecord:   auditRec,
		}, nil
	}

	// 2. Policy Authorization Evaluation
	decision := p.policySet.EvaluateToolCall(sess.Subject, toolParams.Name, toolParams.Arguments)
	if decision.IsDeny() {
		auditRec.Decision = policy.EffectDeny
		auditRec.Violations = append(auditRec.Violations, decision.Reason)
		auditRec.Error = decision.Reason
		auditRec.LatencyMicros = time.Since(start).Microseconds()
		_ = p.emitAudit(ctx, auditRec)

		errResp := &mcp.Message{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   mcp.NewPolicyViolationError(toolParams.Name, decision.Reason),
		}
		resBytes, _ := json.Marshal(errResp)
		return &InboundResult{
			Action:        ActionBlockWithError,
			Payload:       resBytes,
			ErrorResponse: errResp,
			ToolName:      toolParams.Name,
			AuditRecord:   auditRec,
		}, nil
	}

	// 3. Inbound DLP Scan (inspect tool arguments for prompt injection / shell escapes)
	var findings []dlp.Finding
	if p.scanner != nil && len(toolParams.Arguments) > 0 {
		findings, err = p.scanner.Scan(ctx, toolParams.Arguments, dlp.DirectionInbound)
		if err != nil {
			// Fail-closed on DLP scanner error
			auditRec.Decision = policy.EffectDeny
			auditRec.Error = fmt.Sprintf("DLP scanner failure: %v", err)
			auditRec.LatencyMicros = time.Since(start).Microseconds()
			_ = p.emitAudit(ctx, auditRec)

			errResp := &mcp.Message{
				JSONRPC: "2.0",
				ID:      msg.ID,
				Error:   mcp.NewError(mcp.CodeInternalError, "Inbound DLP scan error", nil),
			}
			resBytes, _ := json.Marshal(errResp)
			return &InboundResult{
				Action:        ActionBlockWithError,
				Payload:       resBytes,
				ErrorResponse: errResp,
				ToolName:      toolParams.Name,
				AuditRecord:   auditRec,
			}, nil
		}

		// Block immediately if critical/injection findings detected
		for _, f := range findings {
			if f.Category == dlp.CategoryPromptInjection ||
				f.Category == dlp.CategoryCommandInjection ||
				f.Category == dlp.CategoryPathTraversal ||
				f.Severity == dlp.SeverityCritical {
				auditRec.Decision = policy.EffectDeny
				auditRec.FindingsCount = len(findings)
				auditRec.Violations = append(auditRec.Violations, fmt.Sprintf("%s: %s", f.Category, f.RuleName))
				auditRec.LatencyMicros = time.Since(start).Microseconds()
				_ = p.emitAudit(ctx, auditRec)

				errResp := &mcp.Message{
					JSONRPC: "2.0",
					ID:      msg.ID,
					Error:   mcp.NewDLPViolationError(fmt.Sprintf("Inbound security violation: %s", f.Category), len(findings)),
				}
				resBytes, _ := json.Marshal(errResp)
				return &InboundResult{
					Action:        ActionBlockWithError,
					Payload:       resBytes,
					ErrorResponse: errResp,
					ToolName:      toolParams.Name,
					Findings:      findings,
					AuditRecord:   auditRec,
				}, nil
			}
		}
	}

	auditRec.LatencyMicros = time.Since(start).Microseconds()
	_ = p.emitAudit(ctx, auditRec)

	return &InboundResult{
		Action:      ActionForward,
		Payload:     rawPayload,
		ToolName:    toolParams.Name,
		Findings:    findings,
		AuditRecord: auditRec,
	}, nil
}

// InspectOutbound sanitizes a raw response emitted by an MCP server to an AI agent.
func (p *Pipeline) InspectOutbound(
	ctx context.Context,
	sess *session.Session,
	rawPayload []byte,
) (*OutboundResult, error) {
	start := time.Now()
	recID := generateID()

	var msg mcp.Message
	if err := json.Unmarshal(rawPayload, &msg); err != nil {
		// Passthrough or error if unparseable
		return &OutboundResult{
			Action:  ActionForward,
			Payload: rawPayload,
		}, nil
	}

	auditRec := audit.AuditRecord{
		ID:               recID,
		Timestamp:        start.UTC(),
		SessionID:        sess.ID,
		AgentID:          sess.Subject.AgentID,
		Roles:            sess.Subject.Roles,
		Direction:        audit.DirectionOutbound,
		Decision:         policy.EffectAllow,
		PayloadSizeBytes: len(rawPayload),
	}

	// If the message has no result, forward as is
	if len(msg.Result) == 0 || p.scanner == nil {
		auditRec.LatencyMicros = time.Since(start).Microseconds()
		_ = p.emitAudit(ctx, auditRec)
		return &OutboundResult{
			Action:      ActionForward,
			Payload:     rawPayload,
			AuditRecord: auditRec,
		}, nil
	}

	// 1. Scan outbound result bytes for secrets/PII
	findings, err := p.scanner.Scan(ctx, msg.Result, dlp.DirectionOutbound)
	if err != nil {
		// Fail-closed: do not leak unscanned data
		auditRec.Decision = policy.EffectDeny
		auditRec.Error = fmt.Sprintf("Outbound DLP scanner error: %v", err)
		auditRec.LatencyMicros = time.Since(start).Microseconds()
		_ = p.emitAudit(ctx, auditRec)

		errResp := &mcp.Message{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   mcp.NewError(mcp.CodeInternalError, "Outbound DLP inspection failed; payload withheld", nil),
		}
		resBytes, _ := json.Marshal(errResp)
		return &OutboundResult{
			Action:        ActionBlockWithError,
			Payload:       resBytes,
			ErrorResponse: errResp,
			AuditRecord:   auditRec,
		}, nil
	}

	outPayload := rawPayload
	if len(findings) > 0 {
		auditRec.Decision = policy.EffectSanitize
		auditRec.FindingsCount = len(findings)
		for _, f := range findings {
			auditRec.FindingCategories = append(auditRec.FindingCategories, f.Category)
		}

		// Redact secrets/PII from the result block
		redactedResult := p.redactor.Redact(msg.Result, findings)
		msg.Result = redactedResult

		sanitizedBytes, err := json.Marshal(&msg)
		if err == nil {
			outPayload = sanitizedBytes
		}
	}

	// Estimate token usage (heuristic: 1 token ~= 4 bytes)
	estTokens := int64(len(outPayload) / 4)
	sess.AddTokens(estTokens)

	auditRec.LatencyMicros = time.Since(start).Microseconds()
	_ = p.emitAudit(ctx, auditRec)

	return &OutboundResult{
		Action:      ActionForward,
		Payload:     outPayload,
		Findings:    findings,
		AuditRecord: auditRec,
	}, nil
}

func (p *Pipeline) emitAudit(ctx context.Context, rec audit.AuditRecord) error {
	if p.sink == nil {
		return nil
	}
	return p.sink.Emit(ctx, rec)
}
