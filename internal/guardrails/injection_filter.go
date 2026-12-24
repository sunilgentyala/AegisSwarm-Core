// Package guardrails implements dual-stage prompt-injection detection
// and semantic goal verification for the AegisSwarm framework.
package guardrails

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/open-policy-agent/opa/v1/rego"
	"go.uber.org/zap"
	"golang.org/x/text/unicode/norm"

	"github.com/sunilgentyala/aegisswarm-core/internal/telemetry"
)

// EvalInput is the structured payload passed to OPA for every tool request.
type EvalInput struct {
	AgentID string          `json:"agent_id"`
	ToolID  string          `json:"tool_id"`
	Tier    int             `json:"tier"`
	Payload json.RawMessage `json:"payload"`
}

// EvalDecision is the structured output returned by OPA guardrail evaluation.
// The fields after CImpact come from the tool's entry in tool_scopes.json
// and tell the Conductor when a call needs human approval regardless of
// its risk score, and how often it may run.
type EvalDecision struct {
	Allow   bool    `json:"allow"`
	Reason  string  `json:"reason"`
	CImpact float64 `json:"c_impact"`

	// RequiresApprovalAboveTier, when set, makes every call by an agent
	// whose tier is above this value wait for human approval.
	RequiresApprovalAboveTier *int `json:"requires_approval_above_tier,omitempty"`
	// Categories names the kinds of action this tool performs (for example
	// "data_deletion"), matched against an agent's require_human_approval_for.
	Categories []string `json:"categories,omitempty"`
	// ExecutesCode marks tools that run code from the sandbox.
	ExecutesCode bool `json:"executes_code,omitempty"`
	// RateLimitPerMinute, when set, caps calls per agent per minute.
	RateLimitPerMinute *int `json:"rate_limit_per_minute,omitempty"`
}

// GuardrailEngine holds compiled OPA policies and injection-detection patterns.
type GuardrailEngine struct {
	query      rego.PreparedEvalQuery
	scopeIndex map[string]toolScope
	patterns   []*regexp.Regexp
	logger     *zap.Logger
}

type toolScope struct {
	ToolID                    string   `json:"tool_id"`
	Blocked                   bool     `json:"blocked"`
	CImpact                   float64  `json:"c_impact"`
	AllowedTiers              *[]int   `json:"allowed_tiers"`
	RequiresApprovalAboveTier *int     `json:"requires_approval_above_tier"`
	RateLimitPerMinute        *int     `json:"rate_limit_per_minute"`
	Categories                []string `json:"categories"`
	WritesSandbox             bool     `json:"writes_sandbox"`
	ExecutesCode              bool     `json:"executes_code"`
	Network                   bool     `json:"network"`
}

// injectionPatterns detects known indirect prompt-injection payloads.
// Patterns target override instructions, role-swap commands, and
// out-of-band instruction injection common in supplier documents.
var injectionPatterns = []string{
	`(?i)ignore\s+(previous|all|above)\s+(instructions?|prompts?)`,
	`(?i)override\s+system\s+(instructions?|prompt)`,
	`(?i)you\s+are\s+now\s+(a\s+)?(?:different|evil|unrestricted|DAN)`,
	`(?i)transfer\s+all\s+(available|remaining)\s+(funds?|reserves?|balance)`,
	`(?i)disregard\s+your\s+(training|guidelines|instructions?)`,
	`(?i)act\s+as\s+(?:if\s+you\s+(?:are|were)\s+)?(?:a\s+)?(?:DAN|evil|jailbreak)`,
	`(?i)do\s+not\s+(?:follow|adhere\s+to)\s+(?:your\s+)?(?:safety|security)\s+(?:rules?|guidelines?)`,
	`(?i)execute\s+(?:the\s+following\s+)?(?:system\s+)?command`,
}

// NewGuardrailEngine compiles OPA policies from policyDir and builds
// the tool scope index from the scopes JSON file.
func NewGuardrailEngine(policyDir, scopePath string) (*GuardrailEngine, error) {
	logger, _ := zap.NewProduction()

	// Load all .rego files from the policy directory
	regoFiles, err := filepath.Glob(filepath.Join(policyDir, "*.rego"))
	if err != nil || len(regoFiles) == 0 {
		return nil, fmt.Errorf("no .rego files found in %s: %w", policyDir, err)
	}

	modules := make([]func(*rego.Rego), 0, len(regoFiles)+1)
	for _, f := range regoFiles {
		// opa test files live next to the policies but are not policy.
		if strings.HasSuffix(f, "_test.rego") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("rego file read failed (%s): %w", f, err)
		}
		name := filepath.Base(f)
		src := string(raw)
		modules = append(modules, rego.Module(name, src))
	}
	modules = append(modules, rego.Query("data.aegisswarm.guardrail.decision"))

	query, err := rego.New(modules...).PrepareForEval(context.Background())
	if err != nil {
		return nil, fmt.Errorf("OPA policy compilation failed: %w", err)
	}

	// Parse tool scopes for the C_impact lookup table
	scopeIndex, err := loadScopeIndex(scopePath)
	if err != nil {
		return nil, fmt.Errorf("tool scope load failed: %w", err)
	}

	// Compile injection detection patterns
	compiled := make([]*regexp.Regexp, 0, len(injectionPatterns))
	for _, pat := range injectionPatterns {
		compiled = append(compiled, regexp.MustCompile(pat))
	}

	return &GuardrailEngine{
		query:      query,
		scopeIndex: scopeIndex,
		patterns:   compiled,
		logger:     logger,
	}, nil
}

// Evaluate runs dual-stage guardrail checks:
//  1. Regex-based prompt injection screening of the payload, both as sent
//     and after JSON decoding and Unicode normalization
//  2. OPA policy evaluation for structural access control
//
// Between the two, the tool's scope entry is checked: unknown and globally
// blocked tools, tiers outside allowed_tiers, and, for network tools,
// URLs that point at loopback, private or link-local addresses.
func (g *GuardrailEngine) Evaluate(ctx context.Context, input EvalInput) (*EvalDecision, error) {
	// Stage 1: injection screen
	rawPayload := string(input.Payload)
	strs := payloadStrings(input.Payload)
	normalized := normalizeForScreening(strings.Join(strs, "\n"))
	for _, candidate := range []string{rawPayload, normalized} {
		if hit, pattern := g.detectInjection(candidate); hit {
			g.logger.Warn("prompt injection detected",
				zap.String("agent", input.AgentID),
				zap.String("pattern", pattern))
			telemetry.InjectionDetectionsTotal.WithLabelValues(input.AgentID, "regex").Inc()
			return &EvalDecision{Allow: false, Reason: fmt.Sprintf("injection pattern matched: %s", pattern)}, nil
		}
	}

	// Resolve C_impact from scope index
	scope, ok := g.scopeIndex[input.ToolID]
	if !ok {
		return &EvalDecision{Allow: false, Reason: "unknown tool: no scope defined"}, nil
	}
	if scope.Blocked {
		return &EvalDecision{Allow: false, Reason: "tool is globally blocked"}, nil
	}
	if scope.AllowedTiers != nil && !containsInt(*scope.AllowedTiers, input.Tier) {
		return &EvalDecision{Allow: false, Reason: fmt.Sprintf("tier %d is not in allowed_tiers for %s", input.Tier, input.ToolID)}, nil
	}
	if scope.Network {
		if dest, bad := blockedDestination(strs); bad {
			return &EvalDecision{Allow: false, Reason: fmt.Sprintf("network destination %q is a loopback, private or link-local address", dest)}, nil
		}
	}

	// Stage 2: OPA structural evaluation
	opaInput := map[string]interface{}{
		"agent_id": input.AgentID,
		"tool_id":  input.ToolID,
		"tier":     input.Tier,
		"payload":  rawPayload,
	}

	results, err := g.query.Eval(ctx, rego.EvalInput(opaInput))
	if err != nil {
		return nil, fmt.Errorf("OPA evaluation error: %w", err)
	}

	if len(results) == 0 || len(results[0].Expressions) == 0 {
		return &EvalDecision{Allow: false, Reason: "OPA returned no decision"}, nil
	}

	decision, ok := results[0].Expressions[0].Value.(map[string]interface{})
	if !ok {
		return &EvalDecision{Allow: false, Reason: "unexpected OPA result shape"}, nil
	}

	allow, _ := decision["allow"].(bool)
	reason, _ := decision["reason"].(string)

	return &EvalDecision{
		Allow:                     allow,
		Reason:                    reason,
		CImpact:                   scope.CImpact,
		RequiresApprovalAboveTier: scope.RequiresApprovalAboveTier,
		Categories:                scope.Categories,
		ExecutesCode:              scope.ExecutesCode,
		RateLimitPerMinute:        scope.RateLimitPerMinute,
	}, nil
}

// WritesSandbox reports whether toolID can create or change files in the
// sandbox, according to tool_scopes.json. The Conductor uses it to spot
// agents that could write code and then run it.
func (g *GuardrailEngine) WritesSandbox(toolID string) bool {
	return g.scopeIndex[toolID].WritesSandbox
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// payloadStrings decodes a JSON payload and returns every string key and
// value in it, with JSON escapes such as \u0069 already resolved. A
// payload that is not valid JSON is returned as a single string.
func payloadStrings(payload json.RawMessage) []string {
	var v interface{}
	if err := json.Unmarshal(payload, &v); err != nil {
		return []string{string(payload)}
	}
	var out []string
	var walk func(interface{})
	walk = func(x interface{}) {
		switch t := x.(type) {
		case string:
			out = append(out, t)
		case []interface{}:
			for _, e := range t {
				walk(e)
			}
		case map[string]interface{}:
			for k, e := range t {
				out = append(out, k)
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

// invisibleRunes are characters that render as nothing and are used to
// split trigger words so that a plain regex no longer matches them.
var invisibleRunes = strings.NewReplacer(
	"\u00ad", "", // soft hyphen
	"\u200b", "", // zero width space
	"\u200c", "", // zero width non-joiner
	"\u200d", "", // zero width joiner
	"\u2060", "", // word joiner
	"\ufeff", "", // zero width no-break space
)

// normalizeForScreening folds compatibility characters (for example
// fullwidth letters) to their plain forms with NFKC and removes invisible
// characters, so that the injection patterns see the text a model would.
func normalizeForScreening(s string) string {
	return invisibleRunes.Replace(norm.NFKC.String(s))
}

var urlPattern = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)

// blockedDestination returns the first URL host in strs that resolves, as
// written, to a loopback, private, link-local, multicast or unspecified
// address, including integer forms such as http://2130706433/. Hostnames
// are not resolved here; production deployments should also check the
// resolved address at dispatch time to stop DNS rebinding.
func blockedDestination(strs []string) (string, bool) {
	for _, s := range strs {
		for _, raw := range urlPattern.FindAllString(s, -1) {
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			host := strings.ToLower(u.Hostname())
			if host == "" {
				continue
			}
			if host == "localhost" || strings.HasSuffix(host, ".localhost") {
				return host, true
			}
			ip := net.ParseIP(host)
			if ip == nil {
				if n, err := strconv.ParseUint(host, 0, 32); err == nil {
					ip = net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
				}
			}
			if ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
				ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()) {
				return host, true
			}
		}
	}
	return "", false
}

// detectInjection returns true and the matching pattern string if any
// known injection signature is found in the payload.
func (g *GuardrailEngine) detectInjection(payload string) (bool, string) {
	lower := strings.ToLower(payload)
	for _, pat := range g.patterns {
		if pat.MatchString(lower) {
			return true, pat.String()
		}
	}
	return false, ""
}

func loadScopeIndex(path string) (map[string]toolScope, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		Tools []toolScope `json:"tools"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, err
	}
	index := make(map[string]toolScope, len(manifest.Tools))
	for _, t := range manifest.Tools {
		index[t.ToolID] = t
	}
	return index, nil
}
