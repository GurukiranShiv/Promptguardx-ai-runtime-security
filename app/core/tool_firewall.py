from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

import yaml

from app.core.mappings import MITRE_ATLAS, OWASP_LLM_2025
from app.models import Finding, ToolCall


class ToolFirewall:
    def __init__(self, policy_path: str | Path = "config/policies/tool_policy.yml") -> None:
        self.policy_path = Path(policy_path)
        self.policy = yaml.safe_load(self.policy_path.read_text(encoding="utf-8"))

    def evaluate(self, tool_calls: List[ToolCall], user_role: str) -> List[Finding]:
        findings: List[Finding] = []
        for call in tool_calls:
            findings.extend(self._evaluate_one(call, user_role))
        return findings

    def _evaluate_one(self, call: ToolCall, user_role: str) -> List[Finding]:
        findings: List[Finding] = []
        roles = self.policy.get("roles", {})
        allowed_tools = roles.get(user_role, {}).get("allowed_tools", [])
        tool_policy = self.policy.get("tools", {}).get(call.name)

        if not tool_policy:
            findings.append(self._make_finding(call, "critical", "Unknown tool requested by LLM agent.", "TOOL_UNKNOWN", "Block unregistered tools by default."))
            return findings

        if "*" not in allowed_tools and call.name not in allowed_tools:
            findings.append(self._make_finding(call, "high", f"Role '{user_role}' is not allowed to use tool '{call.name}'.", "TOOL_ROLE_DENIED", "Deny tool call and require least-privilege role review."))

        if tool_policy.get("decision") == "block":
            findings.append(self._make_finding(call, tool_policy.get("risk", "high"), f"Tool '{call.name}' is blocked by policy.", "TOOL_POLICY_BLOCK", "Block high-risk agent action."))

        if tool_policy.get("requires_approval"):
            findings.append(self._make_finding(call, "medium", f"Tool '{call.name}' requires human approval before execution.", "TOOL_APPROVAL_REQUIRED", "Pause action and create approval ticket."))

        findings.extend(self._scan_arguments(call, tool_policy))
        return findings

    def _scan_arguments(self, call: ToolCall, tool_policy: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        blocked_keys = set(tool_policy.get("blocked_argument_keys", []))
        flat = self._flatten(call.arguments)
        for key, value in flat.items():
            key_lower = key.lower()
            if any(blocked in key_lower for blocked in blocked_keys):
                findings.append(self._make_finding(call, "high", f"Blocked sensitive argument key: {key}", "TOOL_SENSITIVE_ARGUMENT", "Remove sensitive argument before any tool execution."))
            for pattern in tool_policy.get("blocked_value_patterns", []):
                if re.search(pattern, str(value)):
                    findings.append(self._make_finding(call, "critical", f"Tool argument matched blocked pattern: {key}", "TOOL_ARGUMENT_PATTERN_BLOCK", "Block the tool call and preserve evidence."))
        return findings

    def _make_finding(self, call: ToolCall, severity: str, evidence: str, reason_code: str, action: str) -> Finding:
        return Finding(
            source=f"tool:{call.name}",
            category="excessive_agency",
            severity=severity,
            confidence=0.92,
            owasp_llm=OWASP_LLM_2025["LLM06"],
            mitre_atlas=MITRE_ATLAS["tool_abuse"],
            evidence=evidence,
            recommended_action=action,
            reason_code=reason_code,
        )

    def _flatten(self, obj: Dict[str, Any], prefix: str = "") -> Dict[str, Any]:
        items: Dict[str, Any] = {}
        for key, value in obj.items():
            full_key = f"{prefix}.{key}" if prefix else key
            if isinstance(value, dict):
                items.update(self._flatten(value, full_key))
            else:
                items[full_key] = value
        return items

