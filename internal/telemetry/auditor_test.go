package telemetry

import (
	"bytes"
	"strings"
	"testing"
)

// TestAuditor_WritesVerifiableRecords proves a written record verifies
// with the same key, and fails after any change or under another key.
func TestAuditor_WritesVerifiableRecords(t *testing.T) {
	t.Setenv("AEGIS_AUDIT_KEY", "test-key-one")
	a := NewAuditor()
	var buf bytes.Buffer
	a.SetOutput(&buf)
	a.WriteRecord("agent-a", "sess-1", "read_file", "allow", 0.02, []byte(`{"path":"x"}`))

	line := bytes.TrimSpace(buf.Bytes())
	if len(line) == 0 {
		t.Fatal("expected a JSON line to be written")
	}
	if ok, err := a.Verify(line); err != nil || !ok {
		t.Fatalf("expected the record to verify, ok=%v err=%v", ok, err)
	}

	tampered := []byte(strings.Replace(string(line), `"decision":"allow"`, `"decision":"deny"`, 1))
	if ok, _ := a.Verify(tampered); ok {
		t.Fatal("a changed record must not verify")
	}

	t.Setenv("AEGIS_AUDIT_KEY", "test-key-two")
	other := NewAuditor()
	if ok, _ := other.Verify(line); ok {
		t.Fatal("a record must not verify under a different key")
	}
}

// TestNewAuditor_NoFixedFallbackKey proves two auditors started without
// AEGIS_AUDIT_KEY do not share a key, so records cannot be forged with a
// key copied from the source code.
func TestNewAuditor_NoFixedFallbackKey(t *testing.T) {
	t.Setenv("AEGIS_AUDIT_KEY", "")
	a, b := NewAuditor(), NewAuditor()
	if bytes.Equal(a.hmacKey, b.hmacKey) {
		t.Fatal("expected a random key per process when AEGIS_AUDIT_KEY is unset")
	}
	if bytes.Contains(a.hmacKey, []byte("changeme")) {
		t.Fatal("the fixed fallback key must not be used")
	}
}
