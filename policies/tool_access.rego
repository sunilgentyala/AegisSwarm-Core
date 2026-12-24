package aegisswarm.guardrail

# AegisSwarm OPA Network Access Control Policy
# Controls which tools an agent may use to reach external network resources.
# Every outbound call must be explicitly declared in the tool scope manifest.
# autonomy_tiers.rego consults deny_external_access before it allows any
# tool, so these rules apply to every tier.

import rego.v1

# Deny any attempt to call an external endpoint not in the approved registry
deny_external_access if {
	input.tool_id in external_tools
	not approved_external_destination(input)
}

# Deny network tool calls that embed internal destinations (SSRF vectors).
# The Go guardrail engine also parses URLs in the payload and rejects
# loopback, private and link-local hosts, including integer IP forms.
deny_external_access if {
	input.tool_id in network_tools
	contains(lower(input.payload), "169.254.") # cloud instance metadata endpoint
}

deny_external_access if {
	input.tool_id in network_tools
	contains(lower(input.payload), "::1") # IPv6 loopback
}

deny_external_access if {
	input.tool_id in network_tools
	contains(lower(input.payload), "localhost")
}

approved_external_destination(req) if {
	req.tool_id == "external_api_call"
	req.tier >= 3
}

external_tools := {
	"external_api_call",
	"external_transfer",
}

# Tools that open network connections. Keep in step with "network": true
# in configs/tool_scopes.json.
network_tools := external_tools | {"call_agent"}
