# Industrial Standards Alignment

PromptGuardX is built around practical controls a real organization would expect from an AI security gateway.

## OWASP LLM Top 10 2025

Implemented mappings:

- LLM01: Prompt Injection
- LLM02: Sensitive Information Disclosure
- LLM04: Data and Model Poisoning
- LLM05: Improper Output Handling
- LLM06: Excessive Agency
- LLM07: System Prompt Leakage
- LLM08: Vector and Embedding Weaknesses
- LLM10: Unbounded Consumption

## MITRE ATLAS-style mapping

Findings include AI-specific technique labels such as prompt injection, RAG poisoning, system prompt
extraction, AI-agent tool invocation abuse, and resource exhaustion.

## NIST AI RMF-style governance

The project includes evidence for:

- Govern: policy-driven tool approval and tenant accountability
- Map: model/provider/tenant/RAG/tool metadata
- Measure: risk score, blocked actions, redaction metrics, finding categories
- Manage: block/review/redact decisions and SIEM export

## OpenTelemetry-style attributes

Every incident includes attributes such as:

- `service.name`
- `llm.provider`
- `llm.model`
- `llm.security.risk_score`
- `llm.security.decision`
- `llm.security.categories`

## Production-like controls included

- Privacy-first redaction before evidence storage
- Role-based tool authorization
- Block/review/monitor decisions
- SIEM-ready export formats
- Dockerized API
- Pytest coverage for detection, tool firewall, and exporters

