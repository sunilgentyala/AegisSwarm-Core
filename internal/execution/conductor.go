// Package execution implements the AegisSwarm state graph orchestrator.
// The Conductor is the central runtime that routes tasks between agents,
// enforces OPA guardrails before every tool call, and manages escalation.
package execution

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/sunilgentyala/aegisswarm-core/internal/guardrails"
	"github.com/sunilgentyala/aegisswarm-core/internal/identity"
	"github.com/sunilgentyala/aegisswarm-core/internal/telemetry"
)

// ToolRequest represents an agent's intention to invoke an external tool.
type ToolRequest struct {
	AgentID    string          `json:"agent_id"`
	ToolID     string          `json:"tool_id"`
	Parameters json.RawMessage `json:"parameters"`
	Confidence float64         `json:"confidence"` // P_conf in the Rs formula
}

// ToolResponse carries the outcome of an executed tool invocation.
type ToolResponse struct {
	ToolID    string      `json:"tool_id"`
	Success   bool        `json:"success"`
	Result    interface{} `json:"result,omitempty"`
	Error     string      `json:"error,omitempty"`
	Escalated bool        `json:"escalated"`
}

// AgentConfig mirrors the relevant fields from agents_manifest.json.
type AgentConfig struct {
	ID                      string   `json:"id"`
	AutonomyTier            int      `json:"autonomy_tier"`
	AllowedTools            []string `json:"allowed_tools"`
	DeniedTools             []string `json:"denied_tools"`
	MaxTokenBudget          int      `json:"max_token_budget"`
	EscalationThreshold     float64  `json:"escalation_threshold"`
	SessionTTLSeconds       int      `json:"session_ttl_seconds"`
	RequireHumanApprovalFor []string `json:"require_human_approval_for"`
}

// Conductor routes agent tool requests through identity verification,
// guardrail evaluation, and escalation logic before allowing execution.
type Conductor struct {
	mu              sync.RWMutex
	agents          map[string]*AgentConfig
	sessions        map[string]*identity.SessionState
	idManager       *identity.SPIFFEManager
	guardrails      *guardrails.GuardrailEngine
	logger          *zap.Logger
	approvals       *ApprovalGate
	approvalTimeout time.Duration
	auditor         *telemetry.Auditor
}

// NewConductor reads the agent manifest and wires up the runtime.
func NewConductor(manifestPath string, idMgr *identity.SPIFFEManager, gr *guardrails.GuardrailEngine) (*Conductor, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("agent manifest read failed: %w", err)
	}

	var manifest struct {
		Agents []AgentConfig `json:"agents"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("agent manifest parse failed: %w", err)
	}

	agents := make(map[string]*AgentConfig, len(manifest.Agents))
	for i := range manifest.Agents {
		agents[manifest.Agents[i].ID] = &manifest.Agents[i]
	}

	logger, _ := zap.NewProduction()

	return &Conductor{
		agents:          agents,
		sessions:        make(map[string]*identity.SessionState),
		idManager:       idMgr,
		guardrails:      gr,
		logger:          logger,
		approvalTimeout: 5 * time.Minute,
		auditor:         telemetry.NewAuditor(),
	}, nil
}

// SetAuditor overrides the default Auditor (see telemetry.NewAuditor),
// primarily so tests and deployments that source the HMAC key from a KMS
// can inject their own instance instead of relying on AEGIS_AUDIT_KEY.
func (c *Conductor) SetAuditor(a *telemetry.Auditor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.auditor = a
}

// SetApprovalGate wires the cryptographic human-approval mechanism used by
// requestHumanApproval. Until this is called, escalated requests fail
// closed: ExecuteTool will refuse to proceed rather than silently
// auto-approving, because there is no configured way to obtain a genuine
// operator clearance.
func (c *Conductor) SetApprovalGate(gate *ApprovalGate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.approvals = gate
}

// SetApprovalTimeout overrides the default 5-minute window a caller will
// wait for a signed operator token before the escalation is treated as
// denied. It is bounded by the caller's own context deadline regardless.
func (c *Conductor) SetApprovalTimeout(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.approvalTimeout = d
}

// AgentTier returns the configured autonomy tier for a given agent ID.
func (c *Conductor) AgentTier(agentID string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if cfg, ok := c.agents[agentID]; ok {
		return cfg.AutonomyTier
	}
	return 0
}

// ExecuteTool is the single choke point for all agent tool calls.
// It applies the Rs = C_impact * (1 - P_conf) risk metric to decide
// whether to execute immediately, escalate, or block.
func (c *Conductor) ExecuteTool(ctx context.Context, req ToolRequest) (*ToolResponse, error) {
	c.mu.RLock()
	cfg, ok := c.agents[req.AgentID]
	c.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("unknown agent: %s", req.AgentID)
	}

	// Enforce tool allow-list before anything else
	if !c.toolPermitted(cfg, req.ToolID) {
		c.logger.Warn("tool blocked by allow-list",
			zap.String("agent", req.AgentID),
			zap.String("tool", req.ToolID))
		c.record(req, "deny", 0)
		return &ToolResponse{ToolID: req.ToolID, Error: "tool not in agent allow-list"}, nil
	}

	// P_conf is reported by the agent itself. A value above 1 makes Rs
	// negative and a NaN makes every comparison false, either of which
	// would let an agent talk its way past escalation. Reject anything
	// outside [0, 1] instead of scoring it.
	if math.IsNaN(req.Confidence) || req.Confidence < 0 || req.Confidence > 1 {
		c.logger.Warn("tool blocked: confidence out of range",
			zap.String("agent", req.AgentID),
			zap.String("tool", req.ToolID),
			zap.Float64("p_conf", req.Confidence))
		c.record(req, "deny", 0)
		return &ToolResponse{ToolID: req.ToolID, Error: "confidence must be a number between 0 and 1"}, nil
	}

	// Evaluate OPA guardrails
	decision, err := c.guardrails.Evaluate(ctx, guardrails.EvalInput{
		AgentID: req.AgentID,
		ToolID:  req.ToolID,
		Tier:    cfg.AutonomyTier,
		Payload: req.Parameters,
	})
	if err != nil || !decision.Allow {
		reason := "OPA guardrail denial"
		if err != nil {
			reason = err.Error()
		} else if decision.Reason != "" {
			reason = decision.Reason
		}
		c.logger.Warn("tool blocked by OPA guardrail",
			zap.String("agent", req.AgentID),
			zap.String("tool", req.ToolID),
			zap.String("reason", reason))
		c.record(req, "deny", 0)
		return &ToolResponse{ToolID: req.ToolID, Error: reason}, nil
	}

	// Compute dynamic risk score Rs = C_impact * (1 - P_conf)
	cImpact := decision.CImpact
	rs := cImpact * (1.0 - req.Confidence)
	rs = math.Round(rs*1000) / 1000

	c.logger.Info("risk score computed",
		zap.String("agent", req.AgentID),
		zap.String("tool", req.ToolID),
		zap.Float64("c_impact", cImpact),
		zap.Float64("p_conf", req.Confidence),
		zap.Float64("rs", rs))
	telemetry.RiskScoreHistogram.WithLabelValues(req.AgentID, req.ToolID).Observe(rs)

	// Escalate to human operator if Rs breaches the agent's configured threshold
	if rs >= cfg.EscalationThreshold {
		c.logger.Warn("escalation triggered",
			zap.String("agent", req.AgentID),
			zap.Float64("rs", rs),
			zap.Float64("threshold", cfg.EscalationThreshold))
		telemetry.EscalationTotal.WithLabelValues(req.AgentID).Inc()
		if err := c.requestHumanApproval(ctx, req, rs); err != nil {
			c.record(req, "escalate_denied", rs)
			return &ToolResponse{
				ToolID:    req.ToolID,
				Error:     fmt.Sprintf("escalation approval failed: %v", err),
				Escalated: true,
			}, nil
		}
	}

	c.record(req, "allow", rs)
	return c.dispatch(ctx, req)
}

// record writes an HMAC-signed audit entry and increments the
// aegisswarm_tool_calls_total Prometheus counter for this decision. It is
// the single place ExecuteTool's outcomes reach the audit trail and
// metrics described in the README ("Built for audit from day one").
func (c *Conductor) record(req ToolRequest, decision string, riskScore float64) {
	c.mu.RLock()
	auditor := c.auditor
	c.mu.RUnlock()
	if auditor != nil {
		auditor.WriteRecord(req.AgentID, "", req.ToolID, decision, riskScore, req.Parameters)
	}
	telemetry.ToolCallsTotal.WithLabelValues(req.AgentID, req.ToolID, decision).Inc()
}

// dispatch routes the validated request to the sandboxed tool executor.
func (c *Conductor) dispatch(ctx context.Context, req ToolRequest) (*ToolResponse, error) {
	result, err := RunInSandbox(ctx, req.ToolID, req.Parameters)
	if err != nil {
		return &ToolResponse{ToolID: req.ToolID, Success: false, Error: err.Error()}, nil
	}
	return &ToolResponse{ToolID: req.ToolID, Success: true, Result: result}, nil
}

// toolPermitted checks both the deny-list (hard block) and allow-list for the agent.
func (c *Conductor) toolPermitted(cfg *AgentConfig, toolID string) bool {
	for _, denied := range cfg.DeniedTools {
		if denied == toolID {
			return false
		}
	}
	for _, allowed := range cfg.AllowedTools {
		if allowed == toolID {
			return true
		}
	}
	return false
}

// requestHumanApproval freezes the execution thread and waits for an
// authenticated operator to provide cryptographic clearance, verified via
// ApprovalGate (see approval.go). Execution does not proceed past this
// call unless a validly signed ApprovalToken matching this exact request
// is submitted before the approval window closes.
//
// The transport that notifies an on-call human and carries their decision
// back into the process (an enterprise ITSM webhook such as PagerDuty or
// ServiceNow, a Slack action, an internal approvals UI) is a documented
// integration point, not implemented by this reference framework: whatever
// transport is used, it must ultimately call ApprovalGate.Submit with a
// token signed by the operator's private key. What is implemented and
// enforced here is the blocking wait and the cryptographic verification of
// that token; there is no path through this function that returns nil
// without a genuine, signature-verified clearance.
func (c *Conductor) requestHumanApproval(ctx context.Context, req ToolRequest, rs float64) error {
	c.mu.RLock()
	gate := c.approvals
	timeout := c.approvalTimeout
	c.mu.RUnlock()

	if gate == nil {
		c.logger.Error("escalation requires human approval but no ApprovalGate is configured; failing closed",
			zap.String("agent", req.AgentID),
			zap.String("tool", req.ToolID))
		return fmt.Errorf("escalated action requires human approval but no ApprovalGate is configured (fail-closed, not auto-approved)")
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}

	requestID := fmt.Sprintf("%s|%s|%d", req.AgentID, req.ToolID, time.Now().UnixNano())

	c.logger.Info("waiting for human approval",
		zap.String("agent", req.AgentID),
		zap.String("tool", req.ToolID),
		zap.String("request_id", requestID),
		zap.Float64("risk_score", rs))

	// Respect the caller's context deadline; default approval window on top of it.
	approvalCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tok, err := gate.Await(approvalCtx, PendingApproval{
		RequestID: requestID,
		AgentID:   req.AgentID,
		ToolID:    req.ToolID,
		RiskScore: rs,
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		c.logger.Warn("human approval not obtained",
			zap.String("agent", req.AgentID),
			zap.String("tool", req.ToolID),
			zap.String("request_id", requestID),
			zap.Error(err))
		return fmt.Errorf("human approval not obtained: %w", err)
	}

	c.logger.Info("human approval granted, cryptographic clearance verified",
		zap.String("agent", req.AgentID),
		zap.String("tool", req.ToolID),
		zap.String("request_id", requestID))
	_ = tok
	return nil
}

// Shutdown drains in-flight requests and terminates all active sessions.
func (c *Conductor) Shutdown(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, sess := range c.sessions {
		sess.Terminate()
	}
	c.logger.Info("conductor shutdown complete")
	_ = c.logger.Sync()
}
