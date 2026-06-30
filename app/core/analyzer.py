from __future__ import annotations

from datetime import datetime, timezone
from typing import List

from app.core.detector import LLMThreatDetector
from app.core.pii import redact_text
from app.core.rag_scanner import scan_rag_contexts
from app.core.risk import analyst_summary, calculate_risk
from app.core.telemetry import build_otel_attributes
from app.core.tool_firewall import ToolFirewall
from app.models import AnalysisResult, Finding, LLMRequest, TimelineEvent


class PromptGuardXAnalyzer:
    def __init__(self, policy_path: str = "config/policies/tool_policy.yml") -> None:
        self.detector = LLMThreatDetector()
        self.tool_firewall = ToolFirewall(policy_path)

    def analyze(self, request: LLMRequest) -> AnalysisResult:
        findings: List[Finding] = []
        redacted_prompt, prompt_pii = redact_text(request.prompt)
        redacted_response, response_pii = redact_text(request.response)
        findings.extend(prompt_pii)
        findings.extend(response_pii)
        findings.extend(self.detector.detect_text(request.prompt, source="prompt"))
        findings.extend(self.detector.detect_text(request.response, source="response"))
        findings.extend(scan_rag_contexts(request.rag_contexts))
        findings.extend(self.tool_firewall.evaluate(request.tool_calls, request.user_role))

        risk_score, risk_level, decision = calculate_risk(findings)
        timeline = self._timeline(request, findings, decision)
        return AnalysisResult(
            tenant=request.tenant,
            user_id=request.user_id,
            user_role=request.user_role,
            provider=request.provider,
            model=request.model,
            decision=decision,
            risk_score=risk_score,
            risk_level=risk_level,
            analyst_summary=analyst_summary(risk_score, risk_level, findings),
            redacted_prompt=redacted_prompt or "",
            redacted_response=redacted_response,
            findings=findings,
            timeline=timeline,
            otel_attributes=build_otel_attributes(request, findings, decision, risk_score),
        )

    def _timeline(self, request: LLMRequest, findings: List[Finding], decision: str) -> List[TimelineEvent]:
        now = datetime.now(timezone.utc).isoformat()
        timeline = [TimelineEvent(timestamp=now, event="request_received", detail=f"Tenant={request.tenant}, model={request.model}, role={request.user_role}")]
        if request.rag_contexts:
            timeline.append(TimelineEvent(timestamp=now, event="rag_context_scanned", detail=f"Scanned {len(request.rag_contexts)} retrieved chunk(s)."))
        if request.tool_calls:
            timeline.append(TimelineEvent(timestamp=now, event="tool_firewall_checked", detail=f"Evaluated {len(request.tool_calls)} agent tool call(s)."))
        for finding in findings[:8]:
            timeline.append(TimelineEvent(timestamp=now, event=finding.reason_code, detail=f"{finding.severity.upper()} - {finding.evidence}"))
        timeline.append(TimelineEvent(timestamp=now, event="policy_decision", detail=f"Final decision: {decision}"))
        return timeline

