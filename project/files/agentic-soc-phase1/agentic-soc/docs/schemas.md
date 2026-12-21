# Shared JSON Schemas (draft v0.1) — agree with Member A, then freeze at the Phase 2 checkpoint

## 1. Alert (from Wazuh / Suricata via MCP `get_wazuh_alerts`)
```json
{
  "alert_id": "A-0001",
  "timestamp": "2026-01-10T10:15:32Z",
  "source": "wazuh",
  "rule_id": "5710",
  "rule_description": "sshd: attempt to login using a non-existent user",
  "severity": 5,
  "agent": {"name": "test-vm-1", "ip": "192.168.56.101"},
  "src_ip": "203.0.113.45",
  "user": "admin",
  "raw_log": "..."
}
```

## 2. Tool call (agent -> MCP server)
```json
{
  "tool": "check_virustotal",
  "arguments": {"ip": "203.0.113.45"},
  "request_id": "req-001"
}
```

## 3. Tool result (MCP server -> agent)
```json
{
  "request_id": "req-001",
  "tool": "check_virustotal",
  "status": "ok",
  "data": {"malicious_votes": 12, "total_engines": 90, "reputation": -15},
  "error": null
}
```

## 4. Action request (Responder -> human approval -> MCP)
```json
{
  "action_id": "ACT-001",
  "alert_id": "A-0001",
  "action": "block_ip",
  "target": "203.0.113.45",
  "reason": "12/90 engines flag IP; repeated invalid SSH logins",
  "evidence": ["A-0001", "req-001"],
  "risk_level": "medium",
  "requires_approval": true,
  "status": "pending"
}
```
`status`: pending | approved | rejected | executed | undone

## Tool names (to be frozen)
- `get_wazuh_alerts`
- `check_virustotal`
- `block_ip`
- `undo_block`
