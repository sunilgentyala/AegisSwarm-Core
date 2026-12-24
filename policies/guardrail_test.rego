package aegisswarm.guardrail_test

import rego.v1

import data.aegisswarm.guardrail

test_tier1_read_file_allowed if {
	guardrail.decision.allow with input as {"agent_id": "a", "tool_id": "read_file", "tier": 1, "payload": "{\"path\": \"notes.txt\"}"}
}

test_tier1_write_file_denied if {
	not guardrail.decision.allow with input as {"agent_id": "a", "tool_id": "write_file", "tier": 1, "payload": "{}"}
}

test_globally_blocked_tool_denied_at_tier4 if {
	d := guardrail.decision with input as {"agent_id": "a", "tool_id": "execute_shell", "tier": 4, "payload": "{}"}
	not d.allow
	d.reason == "tool is globally blocked by policy"
}

test_metadata_endpoint_denied if {
	d := guardrail.decision with input as {"agent_id": "a", "tool_id": "external_api_call", "tier": 3, "payload": "{\"url\": \"http://169.254.169.254/latest/meta-data/\"}"}
	not d.allow
	d.reason == "network destination denied by tool access policy"
}

test_localhost_denied_case_insensitive if {
	not guardrail.decision.allow with input as {"agent_id": "a", "tool_id": "call_agent", "tier": 3, "payload": "{\"url\": \"http://LocalHost:8080/admin\"}"}
}

test_localhost_in_file_content_allowed if {
	guardrail.decision.allow with input as {"agent_id": "a", "tool_id": "write_file", "tier": 2, "payload": "{\"path\": \"README.md\", \"content\": \"Open http://localhost:8080\"}"}
}

test_tier3_external_api_call_allowed if {
	guardrail.decision.allow with input as {"agent_id": "a", "tool_id": "external_api_call", "tier": 3, "payload": "{\"url\": \"https://api.example.com/v1\"}"}
}

test_tier2_external_api_call_denied if {
	not guardrail.decision.allow with input as {"agent_id": "a", "tool_id": "external_api_call", "tier": 2, "payload": "{}"}
}
