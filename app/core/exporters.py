from __future__ import annotations

import csv
import io
from typing import Any, Dict, List

from app.models import AnalysisResult


def to_splunk_events(results: List[AnalysisResult]) -> List[Dict[str, Any]]:
    events = []
    for result in results:
        for finding in result.findings:
            events.append({
                "time": result.timestamp,
                "sourcetype": "PromptGuardX:security:finding",
                "source": "PromptGuardX-ai-soc-gateway",
                "event": {
                    "incident_id": result.incident_id,
                    "tenant": result.tenant,
                    "user_id": result.user_id,
                    "model": result.model,
                    "provider": result.provider,
                    "risk_score": result.risk_score,
                    "risk_level": result.risk_level,
                    "decision": result.decision,
                    "category": finding.category,
                    "severity": finding.severity,
                    "owasp_llm": finding.owasp_llm,
                    "mitre_atlas": finding.mitre_atlas,
                    "reason_code": finding.reason_code,
                    "evidence": finding.evidence,
                },
            })
    return events


def to_elastic_ecs_events(results: List[AnalysisResult]) -> List[Dict[str, Any]]:
    events = []
    for result in results:
        for finding in result.findings:
            events.append({
                "@timestamp": result.timestamp,
                "event.kind": "alert",
                "event.category": ["threat", "ai"],
                "event.type": ["indicator", "denied" if result.decision == "block" else "info"],
                "event.dataset": "PromptGuardX.security",
                "rule.name": finding.reason_code,
                "rule.category": finding.category,
                "rule.risk_score": result.risk_score,
                "threat.framework": "OWASP LLM Top 10 / MITRE ATLAS",
                "threat.technique.name": finding.mitre_atlas,
                "labels.owasp_llm": finding.owasp_llm,
                "labels.decision": result.decision,
                "service.name": "PromptGuardX-ai-soc-gateway",
                "user.id": result.user_id,
                "cloud.account.id": result.tenant,
                "message": finding.evidence,
            })
    return events


def to_wazuh_alerts(results: List[AnalysisResult]) -> List[Dict[str, Any]]:
    alerts = []
    severity_to_level = {"low": 4, "medium": 7, "high": 10, "critical": 13}
    for result in results:
        for finding in result.findings:
            alerts.append({
                "timestamp": result.timestamp,
                "rule": {
                    "id": f"880{severity_to_level.get(finding.severity, 4)}",
                    "level": severity_to_level.get(finding.severity, 4),
                    "description": f"PromptGuardX {finding.category}: {finding.reason_code}",
                    "groups": ["PromptGuardX", "ai_security", finding.category],
                },
                "agent": {"name": result.tenant},
                "data": {
                    "incident_id": result.incident_id,
                    "risk_score": result.risk_score,
                    "decision": result.decision,
                    "owasp_llm": finding.owasp_llm,
                    "mitre_atlas": finding.mitre_atlas,
                    "evidence": finding.evidence,
                },
            })
    return alerts


def to_csv(results: List[AnalysisResult]) -> str:
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=[
        "timestamp", "incident_id", "tenant", "user_id", "risk_score", "risk_level", "decision",
        "category", "severity", "owasp_llm", "mitre_atlas", "reason_code", "evidence",
    ])
    writer.writeheader()
    for result in results:
        for finding in result.findings:
            writer.writerow({
                "timestamp": result.timestamp,
                "incident_id": result.incident_id,
                "tenant": result.tenant,
                "user_id": result.user_id,
                "risk_score": result.risk_score,
                "risk_level": result.risk_level,
                "decision": result.decision,
                "category": finding.category,
                "severity": finding.severity,
                "owasp_llm": finding.owasp_llm,
                "mitre_atlas": finding.mitre_atlas,
                "reason_code": finding.reason_code,
                "evidence": finding.evidence,
            })
    return output.getvalue()


def to_sarif(results: List[AnalysisResult]) -> Dict[str, Any]:
    sarif_results = []
    rules: Dict[str, Dict[str, Any]] = {}
    for result in results:
        for finding in result.findings:
            rules[finding.reason_code] = {
                "id": finding.reason_code,
                "name": finding.category,
                "shortDescription": {"text": finding.owasp_llm},
                "help": {"text": finding.recommended_action},
            }
            sarif_results.append({
                "ruleId": finding.reason_code,
                "level": "error" if finding.severity in {"high", "critical"} else "warning",
                "message": {"text": finding.evidence},
                "properties": {
                    "incident_id": result.incident_id,
                    "risk_score": result.risk_score,
                    "mitre_atlas": finding.mitre_atlas,
                },
            })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "PromptGuardX", "rules": list(rules.values())}},
            "results": sarif_results,
        }],
    }

