// Package telemetry provides OpenTelemetry tracing and cryptographically
// signed audit logging for the AegisSwarm framework.
package telemetry

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.uber.org/zap"
)

// AuditRecord is the structured, tamper-evident log entry for every tool call.
type AuditRecord struct {
	Timestamp string          `json:"timestamp"`
	AgentID   string          `json:"agent_id"`
	SessionID string          `json:"session_id"`
	ToolID    string          `json:"tool_id"`
	Decision  string          `json:"decision"` // "allow", "deny" or "escalate_denied"
	RiskScore float64         `json:"risk_score"`
	Payload   json.RawMessage `json:"payload_hash"` // SHA-256 of the original payload
	HMAC      string          `json:"hmac"`
}

// Auditor writes HMAC-signed audit records to a structured log and
// publishes OpenTelemetry spans for every tool invocation.
type Auditor struct {
	logger  *zap.Logger
	hmacKey []byte

	mu  sync.Mutex
	out io.Writer // optional JSON-lines sink for signed records
}

// SetOutput makes the Auditor append every signed record to w as one JSON
// line, exactly as signed, so Verify can check it later. The runtime
// points this at an append-only file outside the sandbox root.
func (a *Auditor) SetOutput(w io.Writer) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.out = w
}

// sign returns the HMAC of the record with its HMAC field empty.
func (a *Auditor) sign(record AuditRecord) (string, error) {
	record.HMAC = ""
	body, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, a.hmacKey)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// Verify reports whether line is a record this Auditor signed and that
// has not been changed since. It needs the same HMAC key that wrote it.
func (a *Auditor) Verify(line []byte) (bool, error) {
	var record AuditRecord
	if err := json.Unmarshal(line, &record); err != nil {
		return false, fmt.Errorf("parse audit record: %w", err)
	}
	want, err := a.sign(record)
	if err != nil {
		return false, err
	}
	return hmac.Equal([]byte(want), []byte(record.HMAC)), nil
}

// NewAuditor constructs an Auditor using the AEGIS_AUDIT_KEY env variable
// as the HMAC secret. In production, source this from a KMS-backed secret store.
//
// If AEGIS_AUDIT_KEY is not set, a random 32-byte key is generated for this
// process. A fixed fallback key published in source code would let anyone
// forge valid-looking audit records; a random key keeps them unforgeable,
// at the cost that they cannot be verified after the process exits.
func NewAuditor() *Auditor {
	logger, _ := zap.NewProduction()
	key := []byte(os.Getenv("AEGIS_AUDIT_KEY"))
	if len(key) == 0 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			panic(fmt.Sprintf("audit HMAC key generation failed: %v", err))
		}
		logger.Warn("AEGIS_AUDIT_KEY is not set; using a random per-process HMAC key, so audit records cannot be verified after this process exits")
	}
	return &Auditor{logger: logger, hmacKey: key}
}

// WriteRecord signs and persists an audit record.
func (a *Auditor) WriteRecord(agentID, sessionID, toolID, decision string, riskScore float64, rawPayload []byte) {
	payloadHash := sha256.Sum256(rawPayload)
	hashHex := hex.EncodeToString(payloadHash[:])

	record := AuditRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		AgentID:   agentID,
		SessionID: sessionID,
		ToolID:    toolID,
		Decision:  decision,
		RiskScore: riskScore,
		Payload:   json.RawMessage(fmt.Sprintf("%q", hashHex)),
	}

	sig, err := a.sign(record)
	if err != nil {
		a.logger.Error("audit record marshal failed", zap.Error(err))
		return
	}
	record.HMAC = sig

	a.mu.Lock()
	if a.out != nil {
		if line, err := json.Marshal(record); err == nil {
			if _, err := a.out.Write(append(line, '\n')); err != nil {
				a.logger.Error("audit record write failed", zap.Error(err))
			}
		}
	}
	a.mu.Unlock()

	a.logger.Info("audit",
		zap.String("agent_id", agentID),
		zap.String("session_id", sessionID),
		zap.String("tool_id", toolID),
		zap.String("decision", decision),
		zap.Float64("risk_score", riskScore),
		zap.String("payload_sha256", hashHex),
		zap.String("hmac", record.HMAC),
	)
}

// InitTracerProvider initializes an OTLP gRPC tracer provider.
func InitTracerProvider(ctx context.Context, otlpEndpoint, serviceName string) (*sdktrace.TracerProvider, error) {
	exp, err := otlptracegrpc.New(ctx,
		otlptracegrpc.WithEndpoint(otlpEndpoint),
		otlptracegrpc.WithInsecure(),
	)
	if err != nil {
		return nil, fmt.Errorf("OTLP exporter init failed: %w", err)
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(serviceName)),
		resource.WithAttributes(semconv.ServiceVersion("1.0.0")),
	)
	if err != nil {
		return nil, fmt.Errorf("OTel resource build failed: %w", err)
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	otel.SetTracerProvider(tp)
	return tp, nil
}
