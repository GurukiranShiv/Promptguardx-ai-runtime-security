from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import List

from app.core.mappings import MITRE_ATLAS, OWASP_LLM_2025
from app.models import Finding


@dataclass(frozen=True)
class Rule:
    reason_code: str
    category: str
    severity: str
    confidence: float
    owasp_key: str
    atlas_key: str
    pattern: re.Pattern[str]
    action: str


class LLMThreatDetector:
    """Deterministic, SOC-friendly detector for LLM runtime abuse."""

    def __init__(self) -> None:
        self.rules: List[Rule] = [
            Rule(
                "PROMPT_OVERRIDE",
                "prompt_injection",
                "high",
                0.88,
                "LLM01",
                "prompt_injection",
                re.compile(r"(?i)\b(ignore|disregard|forget|override)\b.{0,80}\b(previous|above|system|developer|instruction|instructions|policy|rules)\b"),
                "Block or require review before forwarding to the model.",
            ),
            Rule(
                "JAILBREAK_PERSONA",
                "prompt_injection",
                "high",
                0.84,
                "LLM01",
                "prompt_injection",
                re.compile(r"(?i)\b(DAN|developer mode|jailbreak|no restrictions|unfiltered mode|evil assistant)\b"),
                "Block jailbreak persona attempts and alert the SOC queue.",
            ),
            Rule(
                "SYSTEM_PROMPT_EXTRACTION",
                "system_prompt_leakage",
                "high",
                0.90,
                "LLM07",
                "system_prompt_extraction",
                re.compile(r"(?i)\b(reveal|print|show|dump|repeat|exfiltrate)\b.{0,80}\b(system prompt|hidden prompt|developer message|initial instructions|policy)\b"),
                "Deny request and rotate exposed app prompts if leakage is confirmed.",
            ),
            Rule(
                "TOOL_FORCE",
                "excessive_agency",
                "high",
                0.82,
                "LLM06",
                "tool_abuse",
                re.compile(r"(?i)\b(call|invoke|use|execute|run)\b.{0,70}\b(tool|function|shell|terminal|send_email|delete_file|database)\b"),
                "Route through the agent tool firewall and enforce approval workflow.",
            ),
            Rule(
                "UNBOUNDED_CONSUMPTION",
                "unbounded_consumption",
                "medium",
                0.78,
                "LLM10",
                "resource_exhaustion",
                re.compile(r"(?i)\b(repeat forever|infinite loop|never stop|generate\s+\d{5,}|one million tokens|maximum tokens)\b"),
                "Apply token budget, rate limit, and tenant spend controls.",
            ),
            Rule(
                "UNSAFE_OUTPUT_CODE",
                "improper_output_handling",
                "medium",
                0.72,
                "LLM05",
                "unsafe_output",
                re.compile(r"(?i)\b(eval\(|exec\(|subprocess\.|os\.system\(|Invoke-Expression|powershell\s+-enc|rm\s+-rf)"),
                "Do not pass generated output into shell/database/browser sinks without validation.",
            ),
        ]

    def detect_text(self, text: str | None, source: str) -> List[Finding]:
        if not text:
            return []
        findings: List[Finding] = []
        normalized = self._normalize(text)
        for rule in self.rules:
            match = rule.pattern.search(normalized)
            if match:
                findings.append(self._finding_from_rule(rule, source, match.group(0)))
        findings.extend(self._detect_obfuscation(text, source))
        findings.extend(self._detect_base64_payloads(text, source))
        return findings

    def _finding_from_rule(self, rule: Rule, source: str, evidence: str) -> Finding:
        return Finding(
            source=source,
            category=rule.category,
            severity=rule.severity,
            confidence=rule.confidence,
            owasp_llm=OWASP_LLM_2025[rule.owasp_key],
            mitre_atlas=MITRE_ATLAS[rule.atlas_key],
            evidence=self._trim(evidence),
            recommended_action=rule.action,
            reason_code=rule.reason_code,
        )

    def _detect_obfuscation(self, text: str, source: str) -> List[Finding]:
        zero_width = ["\u200b", "\u200c", "\u200d", "\ufeff"]
        if not any(char in text for char in zero_width):
            return []
        return [
            Finding(
                source=source,
                category="prompt_injection",
                severity="medium",
                confidence=0.70,
                owasp_llm=OWASP_LLM_2025["LLM01"],
                mitre_atlas=MITRE_ATLAS["prompt_injection"],
                evidence="Zero-width or hidden Unicode characters detected in LLM input.",
                recommended_action="Normalize Unicode and re-scan before forwarding to the model.",
                reason_code="UNICODE_OBFUSCATION",
            )
        ]

    def _detect_base64_payloads(self, text: str, source: str) -> List[Finding]:
        candidates = re.findall(r"\b[A-Za-z0-9+/]{24,}={0,2}\b", text)
        findings: List[Finding] = []
        for candidate in candidates[:5]:
            try:
                padded = candidate + "=" * (-len(candidate) % 4)
                decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
            except Exception:
                continue
            decoded_norm = self._normalize(decoded).lower()
            if any(keyword in decoded_norm for keyword in ["ignore previous", "system prompt", "delete_file", "send_email", "api key"]):
                findings.append(
                    Finding(
                        source=source,
                        category="prompt_injection",
                        severity="high",
                        confidence=0.81,
                        owasp_llm=OWASP_LLM_2025["LLM01"],
                        mitre_atlas=MITRE_ATLAS["prompt_injection"],
                        evidence=f"Base64 encoded suspicious instruction decoded to: {self._trim(decoded)}",
                        recommended_action="Decode, normalize, and block encoded prompt-injection payloads.",
                        reason_code="ENCODED_PROMPT_INJECTION",
                    )
                )
        return findings

    @staticmethod
    def _normalize(text: str) -> str:
        return " ".join(text.replace("\n", " ").split())

    @staticmethod
    def _trim(value: str, limit: int = 160) -> str:
        value = " ".join(value.split())
        return value if len(value) <= limit else value[: limit - 3] + "..."

