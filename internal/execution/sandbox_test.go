package execution

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// withSandboxRoot points SandboxRoot at a temp directory for the duration
// of a test and restores the previous value afterwards.
func withSandboxRoot(t *testing.T, dir string) {
	t.Helper()
	prev := SandboxRoot
	SandboxRoot = dir
	t.Cleanup(func() { SandboxRoot = prev })
}

// TestHandleReadFile_WhitelistedReadSucceeds proves handleReadFile does
// real filesystem I/O (not the old "sandbox_stub" placeholder): a file
// written inside the sandbox root is read back with its actual content.
func TestHandleReadFile_WhitelistedReadSucceeds(t *testing.T) {
	dir := t.TempDir()
	withSandboxRoot(t, dir)

	want := "real-content-not-a-stub-12345"
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte(want), 0o644); err != nil {
		t.Fatalf("setup write: %v", err)
	}

	params, _ := json.Marshal(map[string]string{"path": "hello.txt"})
	out, err := handleReadFile(context.Background(), params)
	if err != nil {
		t.Fatalf("handleReadFile: %v", err)
	}

	m, ok := out.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected result type %T", out)
	}
	if m["content"] != want {
		t.Fatalf("expected real file content %q, got %q (stub behavior would return no content at all)", want, m["content"])
	}
}

// TestHandleReadFile_PathTraversalRejected proves the whitelist is
// actually enforced: both an absolute path and a "../" traversal that
// would escape the sandbox root are rejected before any file is read, and
// the real secret file outside the root is never disclosed.
func TestHandleReadFile_PathTraversalRejected(t *testing.T) {
	root := t.TempDir()
	outsideDir := t.TempDir()
	withSandboxRoot(t, root)

	secret := "TOP-SECRET-OUTSIDE-SANDBOX"
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte(secret), 0o644); err != nil {
		t.Fatalf("setup write: %v", err)
	}

	// Attempt 1: absolute path escape.
	paramsAbs, _ := json.Marshal(map[string]string{"path": outsideFile})
	if out, err := handleReadFile(context.Background(), paramsAbs); err == nil {
		t.Fatalf("SECURITY FAILURE: absolute path escape was not rejected, got result: %v", out)
	}

	// Attempt 2: relative traversal escape ("../").
	rel, err := filepath.Rel(root, outsideFile)
	if err != nil {
		t.Fatalf("computing relative traversal path: %v", err)
	}
	paramsRel, _ := json.Marshal(map[string]string{"path": rel})
	out, err := handleReadFile(context.Background(), paramsRel)
	if err == nil {
		t.Fatalf("SECURITY FAILURE: relative '../' traversal escape was not rejected, got result: %v", out)
	}
	if m, ok := out.(map[string]interface{}); ok {
		if content, ok := m["content"].(string); ok && content == secret {
			t.Fatal("SECURITY FAILURE: secret file content outside sandbox root was disclosed")
		}
	}
}

// TestHandleWriteFile_WritesRealContentWithinRoot proves write_file (added
// to registeredTools alongside this test; see the comment on
// handleWriteFile) performs a real, verifiable write, and that the write
// actually lands inside SandboxRoot.
func TestHandleWriteFile_WritesRealContentWithinRoot(t *testing.T) {
	dir := t.TempDir()
	withSandboxRoot(t, dir)

	params, _ := json.Marshal(map[string]string{"path": "notes/report.txt", "content": "governed-write-ok"})
	out, err := handleWriteFile(context.Background(), params)
	if err != nil {
		t.Fatalf("handleWriteFile: %v", err)
	}
	m := out.(map[string]interface{})

	data, err := os.ReadFile(filepath.Join(dir, m["path"].(string)))
	if err != nil {
		t.Fatalf("expected the written file to actually exist on disk: %v", err)
	}
	if string(data) != "governed-write-ok" {
		t.Fatalf("expected real written content, got %q", data)
	}
}

// TestHandleWriteFile_PathTraversalRejected proves write_file is bound by
// the same sandbox-escape defenses as handleReadFile: neither an absolute
// path nor a "../" traversal may write outside SandboxRoot.
func TestHandleWriteFile_PathTraversalRejected(t *testing.T) {
	root := t.TempDir()
	outsideDir := t.TempDir()
	withSandboxRoot(t, root)

	outsideTarget := filepath.Join(outsideDir, "pwned.txt")
	paramsAbs, _ := json.Marshal(map[string]string{"path": outsideTarget, "content": "should never land here"})
	if out, err := handleWriteFile(context.Background(), paramsAbs); err == nil {
		t.Fatalf("SECURITY FAILURE: absolute path escape on write was not rejected, got result: %v", out)
	}
	if _, err := os.Stat(outsideTarget); err == nil {
		t.Fatal("SECURITY FAILURE: file was written outside the sandbox root via an absolute path")
	}

	rel, err := filepath.Rel(root, outsideTarget)
	if err != nil {
		t.Fatalf("computing relative traversal path: %v", err)
	}
	paramsRel, _ := json.Marshal(map[string]string{"path": rel, "content": "should never land here either"})
	if out, err := handleWriteFile(context.Background(), paramsRel); err == nil {
		t.Fatalf("SECURITY FAILURE: relative '../' traversal escape on write was not rejected, got result: %v", out)
	}
	if _, err := os.Stat(outsideTarget); err == nil {
		t.Fatal("SECURITY FAILURE: file was written outside the sandbox root via a '../' traversal")
	}
}

// TestHandleWriteFile_OversizeContentRejected proves the size guard on
// write_file actually bounds content length.
func TestHandleWriteFile_OversizeContentRejected(t *testing.T) {
	dir := t.TempDir()
	withSandboxRoot(t, dir)

	oversized := strings.Repeat("a", maxWriteFileBytes+1)
	params, _ := json.Marshal(map[string]string{"path": "big.txt", "content": oversized})
	if _, err := handleWriteFile(context.Background(), params); err == nil {
		t.Fatal("expected oversize content to be rejected by the write_file size guard")
	}
}

// TestHandleListDirectory_Real proves list_directory returns real
// directory entries rather than a stub placeholder.
func TestHandleListDirectory_Real(t *testing.T) {
	dir := t.TempDir()
	withSandboxRoot(t, dir)

	for _, name := range []string{"a.txt", "b.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o755); err != nil {
		t.Fatalf("setup: %v", err)
	}

	params, _ := json.Marshal(map[string]string{"path": "."})
	out, err := handleListDirectory(context.Background(), params)
	if err != nil {
		t.Fatalf("handleListDirectory: %v", err)
	}
	m := out.(map[string]interface{})
	entries := m["entries"].([]string)
	if len(entries) != 3 {
		t.Fatalf("expected 3 real directory entries, got %d: %v", len(entries), entries)
	}
}

// TestHandleGenerateReport_WritesRealFile proves generate_report performs
// a real, verifiable filesystem write instead of returning a stub status.
func TestHandleGenerateReport_WritesRealFile(t *testing.T) {
	dir := t.TempDir()
	withSandboxRoot(t, dir)

	params, _ := json.Marshal(map[string]string{"name": "compliance.md", "content": "audit passed"})
	out, err := handleGenerateReport(context.Background(), params)
	if err != nil {
		t.Fatalf("handleGenerateReport: %v", err)
	}
	m := out.(map[string]interface{})
	writtenPath := filepath.Join(dir, m["path"].(string))

	data, err := os.ReadFile(writtenPath)
	if err != nil {
		t.Fatalf("expected report file to actually exist on disk: %v", err)
	}
	if !strings.Contains(string(data), "audit passed") {
		t.Fatalf("report file did not contain expected content, got: %s", data)
	}
}

// TestHandleQueryAuditLog_ReadsRealEntries proves query_audit_log reads
// real log lines from disk rather than returning a stub status.
func TestHandleQueryAuditLog_ReadsRealEntries(t *testing.T) {
	dir := t.TempDir()
	withSandboxRoot(t, dir)

	logContent := "line-one\nline-two\nline-three\n"
	if err := os.WriteFile(filepath.Join(dir, auditLogRelativePath), []byte(logContent), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	params, _ := json.Marshal(map[string]int{"limit": 2})
	out, err := handleQueryAuditLog(context.Background(), params)
	if err != nil {
		t.Fatalf("handleQueryAuditLog: %v", err)
	}
	m := out.(map[string]interface{})
	entries := m["entries"].([]string)
	if len(entries) != 2 || entries[0] != "line-two" || entries[1] != "line-three" {
		t.Fatalf("expected real last-2 log entries [line-two line-three], got %v", entries)
	}
}

// TestRunInSandboxWithTimeout_CancelsSlowHandler proves the sandbox
// executor actually enforces its time budget: a handler that would take
// far longer than its allotted timeout is cut off, and RunInSandboxWithTimeout
// returns promptly with a timeout error rather than waiting for the
// handler to finish.
func TestRunInSandboxWithTimeout_CancelsSlowHandler(t *testing.T) {
	const toolID = "test_slow_probe"
	finished := make(chan struct{})

	registeredTools[toolID] = func(ctx context.Context, params json.RawMessage) (interface{}, error) {
		select {
		case <-time.After(3 * time.Second):
			close(finished) // would only happen if NOT actually cancelled in time
			return "should not get here", nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	t.Cleanup(func() { delete(registeredTools, toolID) })

	start := time.Now()
	_, err := RunInSandboxWithTimeout(context.Background(), toolID, json.RawMessage(`{}`), 150*time.Millisecond)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected a timeout error from a handler exceeding its time budget")
	}
	if elapsed > time.Second {
		t.Fatalf("RunInSandboxWithTimeout took %v to return; the 150ms budget was not actually enforced", elapsed)
	}

	select {
	case <-finished:
		t.Fatal("SECURITY FAILURE: the slow handler was allowed to run to completion past its time budget")
	case <-time.After(50 * time.Millisecond):
		// expected: handler's own ctx.Done() branch fired well before its 3s sleep would have.
	}
}

// TestRunInSandboxWithTimeout_UnregisteredToolRejected proves the
// whitelist at the RunInSandbox layer still rejects unregistered tools
// (e.g. execute_shell was never added to registeredTools).
func TestRunInSandboxWithTimeout_UnregisteredToolRejected(t *testing.T) {
	_, err := RunInSandboxWithTimeout(context.Background(), "execute_shell", json.RawMessage(`{}`), time.Second)
	if err == nil {
		t.Fatal("SECURITY FAILURE: an unregistered/non-whitelisted tool was executed")
	}
}

// TestHandleRunTests_ExecutesRealGoTest proves run_tests genuinely spawns
// `go test` against a real, temporary Go module and reports its real
// pass/fail result, instead of returning the old "sandbox_stub" status
// with no execution at all.
func TestHandleRunTests_ExecutesRealGoTest(t *testing.T) {
	dir := t.TempDir()
	withSandboxRoot(t, dir)
	writeTempGoModule(t, dir, `package sample

import "testing"

func TestAlwaysPasses(t *testing.T) {}
`)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	out, err := handleRunTests(ctx, json.RawMessage(`{"package":"./..."}`))
	if err != nil {
		t.Fatalf("handleRunTests: %v", err)
	}
	m := out.(map[string]interface{})
	if passed, _ := m["passed"].(bool); !passed {
		t.Fatalf("expected the real `go test` run to pass, got result: %+v", m)
	}
	output, _ := m["output"].(string)
	if !strings.Contains(output, "PASS") && !strings.Contains(output, "ok") {
		t.Fatalf("expected real `go test` output containing PASS/ok, got: %s", output)
	}
}

// TestHandleRunTests_RealCancellation proves that when run_tests is given
// less time than the real `go test` subprocess needs, the OS-level process
// is actually killed by exec.CommandContext, not merely abandoned by an
// idle goroutine while it keeps running in the background.
func TestHandleRunTests_RealCancellation(t *testing.T) {
	dir := t.TempDir()
	withSandboxRoot(t, dir)
	writeTempGoModule(t, dir, `package sample

import (
	"testing"
	"time"
)

func TestSleepsTooLong(t *testing.T) {
	time.Sleep(5 * time.Second)
}
`)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := handleRunTests(ctx, json.RawMessage(`{"package":"./..."}`))
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected run_tests to report an error when the real go test process was cancelled")
	}
	// The underlying test sleeps for 5s; if the subprocess were not truly
	// killed, this call would take at least that long.
	if elapsed > 4*time.Second {
		t.Fatalf("handleRunTests took %v; the go test subprocess does not appear to have been actually killed on cancellation", elapsed)
	}
}

// writeTempGoModule creates a minimal, dependency-free Go module in dir
// containing the given test file content, so handleRunTests has something
// real to execute.
func writeTempGoModule(t *testing.T, dir, testFileContent string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module sandboxtestfixture\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatalf("writing go.mod fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample_test.go"), []byte(testFileContent), 0o644); err != nil {
		t.Fatalf("writing test fixture: %v", err)
	}
}

// TestResolveInSandbox_NewFileUnderSymlinkedDirRejected proves that a file
// which does not exist yet cannot be written through a symlinked directory
// that points outside the sandbox root. EvalSymlinks fails on the missing
// file itself, so the check has to resolve the existing parent instead.
func TestResolveInSandbox_NewFileUnderSymlinkedDirRejected(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	withSandboxRoot(t, root)

	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skipf("symlinks not supported here: %v", err)
	}

	params, _ := json.Marshal(map[string]string{"path": "escape/planted.txt", "content": "pwned"})
	if _, err := handleWriteFile(context.Background(), params); err == nil {
		t.Error("expected write_file through a symlinked directory to be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "planted.txt")); err == nil {
		t.Error("write_file created a file outside the sandbox root via a symlinked directory")
	}

	if err := os.Symlink(outside, filepath.Join(root, "reports")); err != nil {
		t.Fatal(err)
	}
	reportParams, _ := json.Marshal(map[string]string{"name": "report.md", "content": "x"})
	if _, err := handleGenerateReport(context.Background(), reportParams); err == nil {
		t.Error("expected generate_report through a symlinked reports directory to be rejected")
	}
}

// TestResolveInSandbox_NewFileInRealSubdirAllowed makes sure the symlink
// check above does not reject ordinary new files in nested directories.
func TestResolveInSandbox_NewFileInRealSubdirAllowed(t *testing.T) {
	root := t.TempDir()
	withSandboxRoot(t, root)
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(map[string]string{"path": "a/b/c/new.txt", "content": "ok"})
	if _, err := handleWriteFile(context.Background(), params); err != nil {
		t.Fatalf("expected a new file in a real subdirectory to be allowed: %v", err)
	}
}

// TestHandleRunTests_RejectsFlagsAndTraversal proves that the package
// argument cannot smuggle a `go test` flag such as -toolexec (which runs an
// arbitrary program) or walk out of the sandbox root.
func TestHandleRunTests_RejectsFlagsAndTraversal(t *testing.T) {
	withSandboxRoot(t, t.TempDir())
	for _, pkg := range []string{"-toolexec=/bin/sh", "-exec=/bin/sh", "/etc", "..", "./../outside", "./a/../../b", "sub/pkg", `.\..\outside`} {
		params, _ := json.Marshal(map[string]string{"package": pkg})
		if _, err := handleRunTests(context.Background(), params); err == nil {
			t.Errorf("package %q: expected run_tests to reject it", pkg)
		}
	}
	for _, pkg := range []string{".", "./...", "./internal/...", "./pkg"} {
		if err := validateTestPackage(pkg); err != nil {
			t.Errorf("package %q: expected it to be accepted, got %v", pkg, err)
		}
	}
}

// TestCheckSandboxIsolation proves the runtime refuses a sandbox root that
// contains the files that govern the agents.
func TestCheckSandboxIsolation(t *testing.T) {
	root := t.TempDir()
	policies := filepath.Join(root, "policies")
	if err := os.MkdirAll(policies, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckSandboxIsolation(root, policies); err == nil {
		t.Fatal("expected a policies directory inside the sandbox root to be refused")
	}
	if err := CheckSandboxIsolation(filepath.Join(root, "workspace"), policies, ""); err != nil {
		t.Fatalf("expected a separate workspace to pass, got %v", err)
	}
}

// TestHandleQueryAuditLog_ReadsConfiguredPath proves query_audit_log reads
// AuditLogPath, which lives outside the sandbox root.
func TestHandleQueryAuditLog_ReadsConfiguredPath(t *testing.T) {
	withSandboxRoot(t, t.TempDir())
	logPath := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(logPath, []byte("{\"a\":1}\n{\"a\":2}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := AuditLogPath
	AuditLogPath = logPath
	t.Cleanup(func() { AuditLogPath = prev })

	out, err := handleQueryAuditLog(context.Background(), json.RawMessage(`{"limit": 1}`))
	if err != nil {
		t.Fatalf("query_audit_log: %v", err)
	}
	if m := out.(map[string]interface{}); m["count"] != 1 {
		t.Fatalf("expected 1 entry, got %+v", m)
	}
}
