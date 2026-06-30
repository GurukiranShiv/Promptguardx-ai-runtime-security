from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from app.models import Finding, LLMRequest


def build_otel_attributes(request: LLMRequest, findings: List[Finding], decision: str, risk_score: int) -> Dict[str, Any]:
    counts = Counter(f.category for f in findings)
    return {
        "service.name": "PromptGuardX-ai-soc-gateway",
        "llm.provider": request.provider,
        "llm.model": request.model,
        "llm.tenant": request.tenant,
        "llm.user.role": request.user_role,
        "llm.request.prompt_chars": len(request.prompt),
        "llm.response.chars": len(request.response or ""),
        "llm.rag.context_count": len(request.rag_contexts),
        "llm.agent.tool_call_count": len(request.tool_calls),
        "llm.security.finding_count": len(findings),
        "llm.security.risk_score": risk_score,
        "llm.security.decision": decision,
        "llm.security.categories": dict(counts),
    }

