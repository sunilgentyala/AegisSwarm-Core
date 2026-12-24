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

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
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
	// Tokens is the model token cost of this step, charged against the
	// agent's session budget (max_token_budget in the manifest).
	Tokens int `json:"tokens,omitempty"`
	// Intent is the agent's one-line statement of why it wants this tool.
	// When a GoalVerifier is configured it must align with the agent's
	// registered goals, or the call is denied.
	Intent string `json:"intent,omitempty"`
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
	// MaxConfidence caps the self-reported P_conf used in the Rs formula,
	// so an agent cannot score its own requests as risk-free. Zero means
	// DefaultMaxConfidence.
	MaxConfidence float64 `json:"max_confidence"`
}

// DefaultMaxConfidence is the P_conf cap applied when an agent's manifest
// entry sets no max_confidence. With it, Rs is never below 10% of C_impact.
const DefaultMaxConfidence = 0.9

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
	goals           *guardrails.GoalVerifier
	callLog         map[string][]time.Time // agent|tool -> recent call times, for rate limits
	now             func() time.Time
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
		callLog:         make(map[string][]time.Time),
		now:             time.Now,
	}, nil
}

// SetGoalVerifier turns on goal drift checking: every request must then
// carry an Intent that matches the agent's registered goals.
func (c *Conductor) SetGoalVerifier(v *guardrails.GoalVerifier) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.goals = v
}

// StartSession discards an agent's current session, so its next request
// opens a fresh one with a full token budget and a new TTL.
func (c *Conductor) StartSession(agentID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sess, ok := c.sessions[agentID]; ok {
		sess.Terminate()
		delete(c.sessions, agentID)
	}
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

// ExecuteTool is the single choke point for all agent tool calls. In
// order, it checks that the request comes from the agent it names (via
// the verified SPIFFE identity on ctx), the agent's allow-list, the
// reported confidence, goal alignment, the guardrails and OPA, the tool's
// rate limit and the agent's session budget. It then applies the
// Rs = C_impact * (1 - P_conf) risk metric, plus the mandatory approval
// rules, to decide whether to execute immediately or wait for a human.
//
// ctx must come from identity.SPIFFEManager.AuthenticatedContext. A
// request on a context with no verified identity, or whose agent_id
// differs from the verified one, is denied.
func (c *Conductor) ExecuteTool(ctx context.Context, req ToolRequest) (*ToolResponse, error) {
	ctx, span := otel.Tracer("github.com/sunilgentyala/aegisswarm-core").Start(ctx, "aegisswarm.ExecuteTool")
	defer span.End()
	span.SetAttributes(attribute.String("aegisswarm.agent_id", req.AgentID), attribute.String("aegisswarm.tool_id", req.ToolID))

	c.mu.RLock()
	cfg, ok := c.agents[req.AgentID]
	goals := c.goals
	c.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("unknown agent: %s", req.AgentID)
	}

	deny := func(reason string, rs float64) (*ToolResponse, error) {
		c.logger.Warn("tool call denied",
			zap.String("agent", req.AgentID),
			zap.String("tool", req.ToolID),
			zap.String("reason", reason))
		span.SetAttributes(attribute.String("aegisswarm.decision", "deny"))
		c.record(req, "deny", rs)
		return &ToolResponse{ToolID: req.ToolID, Error: reason}, nil
	}

	// Bind the request to the agent that actually connected. Without this,
	// any caller could name a more privileged agent in agent_id.
	peer, verified := identity.VerifiedAgentID(ctx)
	if !verified {
		return deny("no verified agent identity on this request (fail closed)", 0)
	}
	if peer != req.AgentID {
		return deny(fmt.Sprintf("agent_id %q does not match the verified identity %q", req.AgentID, peer), 0)
	}

	// Enforce tool allow-list before anything else
	if !c.toolPermitted(cfg, req.ToolID) {
		return deny("tool not in agent allow-list", 0)
	}

	// P_conf is reported by the agent itself. A value above 1 makes Rs
	// negative and a NaN makes every comparison false, either of which
	// would let an agent talk its way past escalation. Reject anything
	// outside [0, 1] instead of scoring it.
	if math.IsNaN(req.Confidence) || req.Confidence < 0 || req.Confidence > 1 {
		return deny("confidence must be a number between 0 and 1", 0)
	}
	if req.Tokens < 0 {
		return deny("tokens must not be negative", 0)
	}

	if goals != nil {
		if err := goals.VerifyAction(req.AgentID, req.Intent); err != nil {
			return deny(err.Error(), 0)
		}
	}

	// Evaluate OPA guardrails
	decision, err := c.guardrails.Evaluate(ctx, guardrails.EvalInput{
		AgentID: req.AgentID,
		ToolID:  req.ToolID,
		Tier:    cfg.AutonomyTier,
		Payload: req.Parameters,
	})
	if err != nil {
		return deny(err.Error(), 0)
	}
	if !decision.Allow {
		reason := "OPA guardrail denial"
		if decision.Reason != "" {
			reason = decision.Reason
		}
		return deny(reason, 0)
	}

	if !c.allowRate(req.AgentID, req.ToolID, decision.RateLimitPerMinute) {
		return deny(fmt.Sprintf("rate limit of %d calls per minute exceeded for %s", *decision.RateLimitPerMinute, req.ToolID), 0)
	}

	sess := c.session(cfg)
	if !sess.IsAlive() {
		return deny("agent session has expired or was terminated; start a new session", 0)
	}
	if cfg.MaxTokenBudget > 0 && req.Tokens > sess.RemainingBudget() {
		return deny(fmt.Sprintf("token budget exceeded: %d requested, %d remaining", req.Tokens, sess.RemainingBudget()), 0)
	}

	// Compute dynamic risk score Rs = C_impact * (1 - P_conf), with the
	// agent's self-reported confidence capped so it can never claim zero risk.
	maxConf := cfg.MaxConfidence
	if maxConf <= 0 || maxConf > 1 {
		maxConf = DefaultMaxConfidence
	}
	pConf := math.Min(req.Confidence, maxConf)
	cImpact := decision.CImpact
	rs := cImpact * (1.0 - pConf)
	rs = math.Round(rs*1000) / 1000

	c.logger.Info("risk score computed",
		zap.String("agent", req.AgentID),
		zap.String("tool", req.ToolID),
		zap.Float64("c_impact", cImpact),
		zap.Float64("p_conf_reported", req.Confidence),
		zap.Float64("p_conf_used", pConf),
		zap.Float64("rs", rs))
	telemetry.RiskScoreHistogram.WithLabelValues(req.AgentID, req.ToolID).Observe(rs)
	span.SetAttributes(attribute.Float64("aegisswarm.rs", rs))

	// Escalate to a human operator if Rs breaches the agent's threshold,
	// or if a rule makes approval mandatory for this agent and tool.
	mandatory := c.mandatoryApprovalReason(cfg, req.ToolID, decision)
	if rs >= cfg.EscalationThreshold || mandatory != "" {
		c.logger.Warn("escalation triggered",
			zap.String("agent", req.AgentID),
			zap.Float64("rs", rs),
			zap.Float64("threshold", cfg.EscalationThreshold),
			zap.String("mandatory_reason", mandatory))
		telemetry.EscalationTotal.WithLabelValues(req.AgentID).Inc()
		if err := c.requestHumanApproval(ctx, req, rs); err != nil {
			span.SetAttributes(attribute.String("aegisswarm.decision", "escalate_denied"))
			c.record(req, "escalate_denied", rs)
			return &ToolResponse{
				ToolID:    req.ToolID,
				Error:     fmt.Sprintf("escalation approval failed: %v", err),
				Escalated: true,
			}, nil
		}
	}

	if cfg.MaxTokenBudget > 0 {
		if err := sess.ConsumeTokens(req.Tokens); err != nil {
			return deny(err.Error(), rs)
		}
		telemetry.TokenBudgetRemaining.WithLabelValues(req.AgentID, sess.SessionID).Set(float64(sess.RemainingBudget()))
	}

	span.SetAttributes(attribute.String("aegisswarm.decision", "allow"))
	c.record(req, "allow", rs)
	return c.dispatch(ctx, req)
}

// mandatoryApprovalReason returns why this call must wait for a human
// regardless of its risk score, or "" if no rule applies:
//   - the tool's requires_approval_above_tier is below the agent's tier;
//   - the agent's require_human_approval_for lists the tool or one of its
//     categories;
//   - the tool executes sandbox code and the agent can also write files
//     to the sandbox, which together amount to running arbitrary code.
func (c *Conductor) mandatoryApprovalReason(cfg *AgentConfig, toolID string, d *guardrails.EvalDecision) string {
	if d.RequiresApprovalAboveTier != nil && cfg.AutonomyTier > *d.RequiresApprovalAboveTier {
		return fmt.Sprintf("%s requires approval above tier %d", toolID, *d.RequiresApprovalAboveTier)
	}
	for _, need := range cfg.RequireHumanApprovalFor {
		if need == toolID {
			return fmt.Sprintf("agent requires approval for %s", toolID)
		}
		for _, cat := range d.Categories {
			if need == cat {
				return fmt.Sprintf("agent requires approval for %s actions", cat)
			}
		}
	}
	if d.ExecutesCode {
		for _, t := range cfg.AllowedTools {
			if t != toolID && c.toolPermitted(cfg, t) && c.guardrails.WritesSandbox(t) {
				return fmt.Sprintf("separation of duties: %s executes code and the agent can also write files with %s", toolID, t)
			}
		}
	}
	return ""
}

// allowRate records a call for agent and tool and reports whether it fits
// within limit calls per rolling minute. A nil limit means no limit.
func (c *Conductor) allowRate(agentID, toolID string, limit *int) bool {
	if limit == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := agentID + "|" + toolID
	now := c.now()
	cutoff := now.Add(-time.Minute)
	kept := c.callLog[key][:0]
	for _, t := range c.callLog[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= *limit {
		c.callLog[key] = kept
		return false
	}
	c.callLog[key] = append(kept, now)
	return true
}

// session returns the agent's current session, opening one on first use
// with the manifest's token budget and TTL.
func (c *Conductor) session(cfg *AgentConfig) *identity.SessionState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sess, ok := c.sessions[cfg.ID]; ok {
		return sess
	}
	ttl := cfg.SessionTTLSeconds
	if ttl <= 0 {
		ttl = int(identity.DefaultTTL / time.Second)
	}
	sess := identity.NewSession(uuid.New().String(), cfg.ID, cfg.AutonomyTier, cfg.MaxTokenBudget, ttl)
	c.sessions[cfg.ID] = sess
	telemetry.SessionsActive.Set(float64(len(c.sessions)))
	return sess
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
