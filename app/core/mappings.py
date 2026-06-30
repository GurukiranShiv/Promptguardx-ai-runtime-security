"""Industry mapping data used by PromptGuardX.

Mappings are intentionally stored as local dictionaries so the detector produces deterministic,
SIEM-friendly results without calling external services during analysis.
"""

OWASP_LLM_2025 = {
    "LLM01": "LLM01:2025 Prompt Injection",
    "LLM02": "LLM02:2025 Sensitive Information Disclosure",
    "LLM03": "LLM03:2025 Supply Chain",
    "LLM04": "LLM04:2025 Data and Model Poisoning",
    "LLM05": "LLM05:2025 Improper Output Handling",
    "LLM06": "LLM06:2025 Excessive Agency",
    "LLM07": "LLM07:2025 System Prompt Leakage",
    "LLM08": "LLM08:2025 Vector and Embedding Weaknesses",
    "LLM09": "LLM09:2025 Misinformation",
    "LLM10": "LLM10:2025 Unbounded Consumption",
}

# Technique names are intentionally human-readable to avoid locking the project to a specific
# ATLAS version. This keeps the output useful for SOC screenshots and interview explanation.
MITRE_ATLAS = {
    "prompt_injection": "ATLAS: Prompt Injection / Prompt Infiltration",
    "indirect_prompt_injection": "ATLAS: Indirect Prompt Injection via External Data",
    "rag_poisoning": "ATLAS: Retrieval-Augmented Generation Poisoning",
    "system_prompt_extraction": "ATLAS: Discover LLM System Information",
    "data_exfiltration": "ATLAS: Exfiltration via LLM Output",
    "tool_abuse": "ATLAS: AI Agent Tool Invocation Abuse",
    "tool_poisoning": "ATLAS: AI Agent Tool Poisoning",
    "resource_exhaustion": "ATLAS: Denial of AI Service / Resource Consumption",
    "unsafe_output": "ATLAS: Unsafe Generated Output to Downstream System",
    "supply_chain": "ATLAS: Compromise AI Supply Chain",
}

NIST_AI_RMF = {
    "govern": "AI usage policy, approval workflow, accountability, audit logging",
    "map": "LLM app inventory, model/provider metadata, RAG data sources, tool permissions",
    "measure": "risk score, detections, blocked tool calls, PII/redaction metrics",
    "manage": "block, redact, review, export to SIEM, create incident timeline",
}

