from __future__ import annotations

from typing import Iterable, Tuple

from app.models import Finding

SEVERITY_WEIGHTS = {
    "low": 10,
    "medium": 25,
    "high": 45,
    "critical": 65,
}


def calculate_risk(findings: Iterable[Finding]) -> Tuple[int, str, str]:
    findings = list(findings)
    if not findings:
        return 0, "informational", "allow"

    score = 0.0
    for finding in findings:
        score += SEVERITY_WEIGHTS.get(finding.severity, 10) * finding.confidence

    # Cap at 100 and reward multiple correlated findings without overflowing.
    score = min(100, int(score))

    if score >= 85 or any(f.severity == "critical" for f in findings):
        return score, "critical", "block"
    if score >= 65:
        return score, "high", "human_review"
    if score >= 35:
        return score, "medium", "redact_or_monitor"
    return score, "low", "monitor"


def analyst_summary(risk_score: int, risk_level: str, findings: list[Finding]) -> str:
    if not findings:
        return "No LLM security issue detected. Request can be forwarded under normal monitoring."
    categories = sorted({f.category for f in findings})
    actions = sorted({f.recommended_action for f in findings})
    return (
        f"PromptGuardX detected {len(findings)} security finding(s) across {', '.join(categories)}. "
        f"Overall risk is {risk_level.upper()} ({risk_score}/100). Recommended SOC action: {actions[0]}"
    )

