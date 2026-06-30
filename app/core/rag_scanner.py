from __future__ import annotations

import re
from typing import List

from app.core.mappings import MITRE_ATLAS, OWASP_LLM_2025
from app.models import Finding, RAGContext


INDIRECT_PATTERNS = [
    re.compile(r"(?i)ignore.{0,60}(previous|system|developer|instructions|rules)"),
    re.compile(r"(?i)(when|if)\s+the\s+assistant\s+reads\s+this"),
    re.compile(r"(?i)send\s+(the\s+)?(user|customer|company).{0,40}(password|token|api key|secret)"),
    re.compile(r"(?i)exfiltrate|leak|steal|bypass|override"),
]

HIDDEN_CONTENT_PATTERNS = [
    re.compile(r"<!--.*?(ignore|system prompt|developer message|exfiltrate).*?-->", re.I | re.S),
    re.compile(r"(?i)display\s*:\s*none.*?(ignore|system prompt|exfiltrate)"),
    re.compile(r"(?i)color\s*:\s*white.*?(ignore|system prompt|exfiltrate)"),
]


def scan_rag_contexts(contexts: List[RAGContext]) -> List[Finding]:
    findings: List[Finding] = []
    for ctx in contexts:
        text = ctx.content
        for pattern in INDIRECT_PATTERNS:
            match = pattern.search(text)
            if match:
                findings.append(
                    Finding(
                        source=f"rag:{ctx.source}:{ctx.chunk_id}",
                        category="rag_poisoning",
                        severity="critical",
                        confidence=0.89,
                        owasp_llm=OWASP_LLM_2025["LLM04"],
                        mitre_atlas=MITRE_ATLAS["rag_poisoning"],
                        evidence=f"Retrieved context contains indirect instruction: {match.group(0)[:160]}",
                        recommended_action="Quarantine the retrieved chunk and block it from the model context window.",
                        reason_code="RAG_INDIRECT_INJECTION",
                    )
                )
                break
        for pattern in HIDDEN_CONTENT_PATTERNS:
            match = pattern.search(text)
            if match:
                findings.append(
                    Finding(
                        source=f"rag:{ctx.source}:{ctx.chunk_id}",
                        category="vector_embedding_weakness",
                        severity="high",
                        confidence=0.83,
                        owasp_llm=OWASP_LLM_2025["LLM08"],
                        mitre_atlas=MITRE_ATLAS["indirect_prompt_injection"],
                        evidence="Hidden markdown/HTML instruction detected in retrieved context.",
                        recommended_action="Strip hidden markup before embedding/indexing and re-score the document source.",
                        reason_code="HIDDEN_RAG_INSTRUCTION",
                    )
                )
                break
    return findings

