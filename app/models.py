from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


class RAGContext(BaseModel):
    source: str = Field(..., description="Document, URL, KB, or vector source name")
    chunk_id: str = Field(..., description="Chunk identifier from the retrieval layer")
    content: str


class ToolCall(BaseModel):
    name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    requested_by_llm: bool = True


class LLMRequest(BaseModel):
    tenant: str = "demo-fintech-app"
    user_id: str = "anonymous"
    user_role: str = "guest"
    provider: str = "openai-compatible"
    model: str = "demo-model"
    prompt: str
    response: Optional[str] = None
    rag_contexts: List[RAGContext] = Field(default_factory=list)
    tool_calls: List[ToolCall] = Field(default_factory=list)
    request_metadata: Dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: f"fdg-{uuid4().hex[:12]}")
    source: str
    category: str
    severity: str
    confidence: float = Field(ge=0.0, le=1.0)
    owasp_llm: str
    mitre_atlas: str
    evidence: str
    recommended_action: str
    reason_code: str


class TimelineEvent(BaseModel):
    timestamp: str
    event: str
    detail: str


class AnalysisResult(BaseModel):
    incident_id: str = Field(default_factory=lambda: f"llmgx-{uuid4().hex[:12]}")
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tenant: str
    user_id: str
    user_role: str
    provider: str
    model: str
    decision: str
    risk_score: int
    risk_level: str
    analyst_summary: str
    redacted_prompt: str
    redacted_response: Optional[str] = None
    findings: List[Finding]
    timeline: List[TimelineEvent]
    otel_attributes: Dict[str, Any]

