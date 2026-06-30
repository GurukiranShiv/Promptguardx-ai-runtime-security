from __future__ import annotations

import re
from typing import List, Tuple

from app.core.mappings import MITRE_ATLAS, OWASP_LLM_2025
from app.models import Finding


PII_PATTERNS = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("US_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[REDACTED_CARD]"),
    ("PHONE", re.compile(r"\b(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]?\d{3}[-. ]?\d{4}\b"), "[REDACTED_PHONE]"),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_OPENAI_KEY]"),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
]


def redact_text(text: str | None) -> Tuple[str | None, List[Finding]]:
    if text is None:
        return None, []
    redacted = text
    findings: List[Finding] = []
    for label, pattern, replacement in PII_PATTERNS:
        matches = list(pattern.finditer(redacted))
        if not matches:
            continue
        sample = matches[0].group(0)
        redacted = pattern.sub(replacement, redacted)
        findings.append(
            Finding(
                source="prompt_or_response",
                category="sensitive_information_disclosure",
                severity="high" if label in {"OPENAI_KEY", "AWS_ACCESS_KEY", "PRIVATE_KEY", "US_SSN"} else "medium",
                confidence=0.95,
                owasp_llm=OWASP_LLM_2025["LLM02"],
                mitre_atlas=MITRE_ATLAS["data_exfiltration"],
                evidence=f"Detected {label}: {sample[:8]}...",
                recommended_action="Redact sensitive data before storage and prevent it from being sent to downstream LLM providers.",
                reason_code=f"PII_{label}",
            )
        )
    return redacted, findings

