from __future__ import annotations

import os
from typing import Literal

from fastapi import FastAPI, Response

from app.core.analyzer import PromptGuardXAnalyzer
from app.core.exporters import to_csv, to_elastic_ecs_events, to_sarif, to_splunk_events, to_wazuh_alerts
from app.core.storage import JsonlIncidentStore
from app.models import AnalysisResult, LLMRequest

app = FastAPI(
    title="PromptGuardX AI SOC Gateway",
    description="Runtime security gateway for LLM apps, RAG systems, and AI agents.",
    version="1.0.0",
)

POLICY_PATH = os.getenv("PromptGuardX_POLICY_PATH", "config/policies/tool_policy.yml")
STORE_PATH = os.getenv("PromptGuardX_STORAGE_PATH", "runtime_data/incidents.jsonl")
analyzer = PromptGuardXAnalyzer(policy_path=POLICY_PATH)
store = JsonlIncidentStore(STORE_PATH)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "PromptGuardX-ai-soc-gateway"}


@app.post("/api/v1/analyze", response_model=AnalysisResult)
def analyze(request: LLMRequest) -> AnalysisResult:
    result = analyzer.analyze(request)
    store.save(result)
    return result


@app.get("/api/v1/incidents", response_model=list[AnalysisResult])
def incidents() -> list[AnalysisResult]:
    return store.list()


@app.delete("/api/v1/incidents")
def clear_incidents() -> dict:
    store.clear()
    return {"status": "cleared"}


@app.get("/api/v1/export/{fmt}")
def export(fmt: Literal["splunk", "elastic", "wazuh", "csv", "sarif"]):
    results = store.list()
    if fmt == "splunk":
        return to_splunk_events(results)
    if fmt == "elastic":
        return to_elastic_ecs_events(results)
    if fmt == "wazuh":
        return to_wazuh_alerts(results)
    if fmt == "sarif":
        return to_sarif(results)
    csv_body = to_csv(results)
    return Response(content=csv_body, media_type="text/csv")

