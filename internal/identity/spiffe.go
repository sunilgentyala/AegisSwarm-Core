// Package identity implements SPIFFE/SPIRE-based cryptographic agent identity.
// Every agent receives a short-lived X.509-SVID and JWT bound to its SPIFFE ID
// so that mutual TLS is enforced at every agent-to-agent call boundary.
package identity

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	SVIDAudience = "aegisswarm.enterprise.local"
	DefaultTTL   = 3600 * time.Second
)

// SPIFFEManager manages short-lived cryptographic identity for a single
// agent instance and validates the identity of peers it talks to.
//
// In a full production deployment this connects to a SPIRE Workload API
// (over SPIFFE_ENDPOINT_SOCKET) to obtain rotating X.509-SVIDs and the
// current trust bundle. Speaking that Workload API wire protocol is a
// documented integration point, not implemented by this reference
// framework (see README). What this type does implement for real is the
// verification side: given a peer's X.509 certificate and a trust bundle
// (which, in production, is exactly what the Workload API would supply),
// it performs genuine certificate-chain verification and SPIFFE URI SAN
// checking, not a string comparison of caller-asserted text.
type SPIFFEManager struct {
	agentID     string
	sessionID   string
	trustDomain string
	trustBundle *x509.CertPool
}

// NewSPIFFEManager bootstraps identity for the given agent. trustBundle is
// the set of CA certificates that a peer's X.509-SVID must chain to in
// order to be accepted by ValidatePeer. Passing a nil trustBundle is
// allowed but means ValidatePeer will fail closed for every peer: no
// certificate will ever verify against an empty root pool, by design,
// rather than falling back to any weaker check.
func NewSPIFFEManager(_ context.Context, agentID string, trustBundle *x509.CertPool) (*SPIFFEManager, error) {
	if agentID == "" {
		return nil, fmt.Errorf("agentID must not be empty")
	}
	return &SPIFFEManager{
		agentID:     agentID,
		sessionID:   uuid.New().String(),
		trustDomain: SVIDAudience,
		trustBundle: trustBundle,
	}, nil
}

// SessionID returns the unique execution session identifier.
func (m *SPIFFEManager) SessionID() string { return m.sessionID }

// AgentID returns the agent identifier.
func (m *SPIFFEManager) AgentID() string { return m.agentID }

// SPIFFEUri returns the canonical SPIFFE URI for this agent.
func (m *SPIFFEManager) SPIFFEUri() string {
	return fmt.Sprintf("spiffe://%s/aegisswarm/agent/%s", SVIDAudience, m.agentID)
}

// ValidatePeer performs real X.509 certificate-based SPIFFE peer
// validation on an mTLS peer certificate:
//
//  1. The certificate must chain to a CA in the configured trust bundle.
//     x509.Certificate.Verify performs genuine signature verification up
//     the chain plus validity-window checking; a self-signed certificate
//     or one issued by an untrusted CA fails here regardless of what its
//     Subject or SAN fields claim.
//  2. The certificate must carry exactly one URI SAN, it must parse as a
//     spiffe:// URI, and its host must equal the expected trust domain.
//
// The identity claim (the URI SAN) is only trusted once it has been read
// out of a certificate whose signature chain has been cryptographically
// verified. A caller-asserted SPIFFE ID string is never enough on its own.
func (m *SPIFFEManager) ValidatePeer(peerCert *x509.Certificate) error {
	if peerCert == nil {
		return fmt.Errorf("no peer certificate presented")
	}
	if m.trustBundle == nil {
		return fmt.Errorf("no trust bundle configured; refusing to validate any peer (fail closed)")
	}

	opts := x509.VerifyOptions{
		Roots:     m.trustBundle,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if _, err := peerCert.Verify(opts); err != nil {
		return fmt.Errorf("peer certificate failed chain verification: %w", err)
	}

	if len(peerCert.URIs) != 1 {
		return fmt.Errorf("peer certificate must carry exactly one URI SAN, found %d", len(peerCert.URIs))
	}

	peerURI := peerCert.URIs[0]
	if peerURI.Scheme != "spiffe" {
		return fmt.Errorf("peer URI SAN %q is not a spiffe:// URI", peerURI.String())
	}
	if peerURI.Host != m.trustDomain {
		return fmt.Errorf("peer URI %q is outside trusted domain %s", peerURI.String(), m.trustDomain)
	}

	return nil
}

// agentPathPrefix is the SPIFFE ID path under which agent identities are
// issued, as in spiffe://aegisswarm.enterprise.local/aegisswarm/agent/<id>.
const agentPathPrefix = "/aegisswarm/agent/"

// VerifyPeerAgent validates peerCert with ValidatePeer and returns the
// agent ID carried in its SPIFFE ID path. The agent ID comes only from a
// certificate whose chain has been verified, never from the caller.
func (m *SPIFFEManager) VerifyPeerAgent(peerCert *x509.Certificate) (string, error) {
	if err := m.ValidatePeer(peerCert); err != nil {
		return "", err
	}
	path := peerCert.URIs[0].Path
	if !strings.HasPrefix(path, agentPathPrefix) {
		return "", fmt.Errorf("peer SPIFFE ID path %q is not an agent identity", path)
	}
	agentID := strings.TrimPrefix(path, agentPathPrefix)
	if agentID == "" || strings.Contains(agentID, "/") {
		return "", fmt.Errorf("peer SPIFFE ID path %q does not name exactly one agent", path)
	}
	return agentID, nil
}

// verifiedPeerKey is unexported, so only this package can attach a
// verified identity to a context, and only through AuthenticatedContext.
type verifiedPeerKey struct{}

// AuthenticatedContext verifies peerCert and returns a child context that
// carries the peer's agent ID. The transport layer calls this once per
// mTLS connection, and execution.Conductor reads the identity back with
// VerifiedAgentID to make sure a request's agent_id matches the agent
// that actually connected.
func (m *SPIFFEManager) AuthenticatedContext(ctx context.Context, peerCert *x509.Certificate) (context.Context, error) {
	agentID, err := m.VerifyPeerAgent(peerCert)
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, verifiedPeerKey{}, agentID), nil
}

// VerifiedAgentID returns the agent ID that AuthenticatedContext attached
// to ctx, and false if the context carries no verified identity.
func VerifiedAgentID(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(verifiedPeerKey{}).(string)
	return id, ok && id != ""
}

// Close releases SPIRE Workload API resources.
func (m *SPIFFEManager) Close() {}
