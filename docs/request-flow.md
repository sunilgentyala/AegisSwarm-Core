# Request flow: one tool call through AegisSwarm-Core

The README's architecture box shows the layers. This page shows the order things happen in when a single agent asks to run a single tool, and which function in the code does each step.

The example is `coder-agent-beta` (Tier 2) asking to run `write_file`.

```mermaid
sequenceDiagram
    autonumber
    participant Peer as Calling agent
    participant ID as Identity layer<br/>identity.SPIFFEManager
    participant C as Conductor<br/>execution.Conductor
    participant G as Guardrails<br/>guardrails.GuardrailEngine
    participant OPA as OPA policies<br/>policies/*.rego
    participant AG as Approval gate<br/>execution.ApprovalGate
    participant Op as Human operator
    participant SB as Sandbox<br/>execution.RunInSandbox
    participant T as Telemetry<br/>telemetry.Auditor + Prometheus

    Note over Peer,ID: Identity: agent-to-agent mTLS
    Peer->>ID: Present X.509-SVID during the mTLS handshake
    ID->>ID: ValidatePeer: verify the chain against the trust bundle,<br/>then check the single spiffe:// URI SAN
    alt Chain or SPIFFE ID invalid
        ID-->>Peer: Reject the connection (fail closed)
    end

    Peer->>C: ExecuteTool(ToolRequest{agent_id, tool_id, parameters, confidence})
    C->>C: Look up the agent in agents_manifest.json
    C->>C: Check denied_tools, then allowed_tools
    alt Tool not on the agent's allow-list
        C->>T: record(decision = "deny")
        C-->>Peer: ToolResponse{error: "tool not in agent allow-list"}
    end
    C->>C: Check that confidence is a number from 0 to 1<br/>(anything else is denied before scoring)

    Note over C,OPA: Ingestion and guardrails: dual-stage evaluation
    C->>G: Evaluate(EvalInput{agent_id, tool_id, tier, payload})
    G->>G: Stage 1: regex injection screen on the raw payload
    G->>G: Look up the tool in tool_scopes.json<br/>(unknown or globally blocked tools are denied)
    G->>OPA: Stage 2: query data.aegisswarm.guardrail.decision
    OPA-->>G: {allow, reason}
    G-->>C: EvalDecision{allow, reason, c_impact}
    alt Guardrails deny
        C->>T: record(decision = "deny")
        C-->>Peer: ToolResponse{error: reason}
    end

    Note over C,Op: Escalation: Rs = C_impact x (1 - P_conf)
    C->>C: Compute Rs and observe it in the risk score histogram
    alt Rs >= the agent's escalation_threshold
        C->>T: escalation_total++
        C->>AG: Await(PendingApproval) blocks this request
        Op->>AG: Submit(ApprovalToken signed with the operator's ed25519 key)
        AG->>AG: Check expiry, ed25519 signature,<br/>and request/agent/tool match
        alt Valid token before the approval window closes
            AG-->>C: Clearance granted
        else Forged, expired, mismatched, or no token
            AG-->>C: Approval window closed
            C->>T: record(decision = "escalate_denied")
            C-->>Peer: ToolResponse{escalated: true, error}
        end
    end

    Note over C,SB: Execution: whitelisted, time-bounded dispatch
    C->>T: record(decision = "allow", rs)
    C->>SB: RunInSandboxWithTimeout(tool_id, parameters, 30s)
    SB->>SB: Find a registered handler (unregistered tools are rejected)
    SB->>SB: resolveInSandbox: reject absolute paths, ../ and symlink escapes
    SB-->>C: Result, error, or timeout
    C-->>Peer: ToolResponse{success, result}
```

## Reading the diagram

**Identity.** `SPIFFEManager.ValidatePeer` (`internal/identity/spiffe.go`) verifies a peer certificate when one agent connects to another. In this reference implementation it is a library call for the transport layer to make during the mTLS handshake. `Conductor.ExecuteTool` itself trusts the `agent_id` field it is given, so a production deployment has to bind that field to the verified SPIFFE ID before the request reaches the Conductor.

**Ingestion and guardrails.** `GuardrailEngine.Evaluate` (`internal/guardrails/injection_filter.go`) runs the regex injection screen first, then the tool scope lookup, then the OPA query. Any one of them can deny the request. The PII/PHI tokenization described in the README is not implemented in this repository yet.

**Escalation.** `Conductor.requestHumanApproval` (`internal/execution/conductor.go`) blocks on `ApprovalGate.Await` (`internal/execution/approval.go`). Only a token whose ed25519 signature verifies against the operator key configured with `--operator-pubkey` unblocks it. With no approval gate configured, every escalation is denied straight away.

**Execution.** `RunInSandboxWithTimeout` (`internal/execution/sandbox.go`) dispatches only to registered handlers and cancels any handler that outlives its time budget. For `run_tests`, the `go test` process is killed on timeout.

**Telemetry.** `Conductor.record` writes an HMAC-signed audit record through `telemetry.Auditor` and increments `aegisswarm_tool_calls_total` for every outcome: `allow`, `deny` and `escalate_denied`.

GitHub renders the Mermaid block above directly. To edit it, paste it into the [Mermaid Live Editor](https://mermaid.live/).
