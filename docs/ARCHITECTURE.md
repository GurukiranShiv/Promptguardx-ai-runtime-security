# Architecture

```mermaid
flowchart LR
    A[LLM App / Chatbot / Agent] --> B[PromptGuardX API]
    B --> C[Prompt + Response Detector]
    B --> D[RAG Context Scanner]
    B --> E[Agent Tool Firewall]
    B --> F[PII + Secret Redactor]
    C --> G[Risk Scoring Engine]
    D --> G
    E --> G
    F --> G
    G --> H[Incident Timeline]
    G --> I[JSONL Evidence Store]
    G --> J[Splunk / Elastic / Wazuh / SARIF Export]
    I --> K[Streamlit SOC Dashboard]
```

## Why this is unique in a cybersecurity portfolio

Most SOC portfolio projects ingest endpoint, cloud, phishing, malware, or vulnerability data.
PromptGuardX creates a new telemetry source: **LLM runtime security events**. It monitors prompts,
responses, RAG chunks, and AI-agent tool calls before they create incidents.

## Runtime flow

1. Application sends prompt, optional response, RAG chunks, and tool calls to `/api/v1/analyze`.
2. Deterministic detectors identify prompt injection, system prompt leakage, encoded payloads, PII,
   RAG poisoning, hidden document instructions, unsafe output, and tool abuse.
3. Findings are mapped to OWASP LLM Top 10 2025 and human-readable MITRE ATLAS-style names.
4. Risk score decides: allow, monitor, redact, human review, or block.
5. Evidence is stored in JSONL and exportable to Splunk, Elastic ECS, Wazuh, CSV, and SARIF.

