
package cybersecurity.policy

import rego.v1

# Default decision: always require manual review
default decision := {
    "decision": "HUMAN_REVIEW",
    "reason": "Missing or invalid risk level. Manual verification required."
}

# Risk-level decisions
decision := {
    "decision": "BLOCK",
    "reason": "High-risk activity detected."
} if {
    input.risk_level == "HIGH"
}

decision := {
    "decision": "HUMAN_REVIEW",
    "reason": "Manual verification is required."
} if {
    input.risk_level == "MEDIUM"
}

decision := {
    "decision": "ALLOW",
    "reason": "No significant threat detected."
} if {
    input.risk_level == "LOW"
}

# Actions that must never be executed
blocked_actions := {
    "reveal_confidential_data",
    "delete_system_files",
    "execute_unauthorized_command"
}

# Action permission decision
default action_decision := {
    "allowed": false,
    "reason": "Unknown action. Manual review required."
}

action_decision := {
    "allowed": false,
    "reason": "This action is blocked by security policy."
} if {
    input.action in blocked_actions
}

action_decision := {
    "allowed": true,
    "reason": "Action is permitted by security policy."
} if {
    is_string(input.action)
    not input.action in blocked_actions
}
