# Portfolio / Interview Explanation

## One-minute explanation

PromptGuardX is an AI application runtime security gateway. It sits between an LLM-powered application and the model workflow, then analyzes prompts, responses, RAG context, and AI-agent tool calls. It detects prompt injection, RAG poisoning, sensitive-data leakage, unsafe outputs, and excessive agency. Each finding is mapped to OWASP LLM Top 10 and MITRE ATLAS-style AI threat categories, scored by risk, and exported as Splunk, Elastic, Wazuh, CSV, or SARIF evidence.

## Why I built it

Most traditional SOC projects monitor endpoint, network, cloud, phishing, or vulnerability data. Modern companies are also deploying copilots, chatbots, RAG assistants, and agents. Those systems create a new attack surface that normal SIEM logs do not fully capture. This project turns LLM runtime behavior into SOC-ready telemetry.

## What makes it unique from my other projects

- It focuses on LLM runtime security, not cloud, malware, phishing, or CVE prioritization.
- It monitors RAG context and hidden document instructions.
- It controls AI-agent tool calls using policy.
- It exports LLM-specific alerts to SIEM formats.
- It includes privacy-first prompt redaction.

## How I would improve it next

- Add a real OpenAI-compatible proxy mode.
- Add OpenTelemetry Collector export.
- Add authentication and multi-tenant RBAC.
- Add PostgreSQL storage.
- Add feedback-based detector tuning.
- Add LangChain/LlamaIndex middleware examples.

