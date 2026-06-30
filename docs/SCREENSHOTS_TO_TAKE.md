# Screenshots to Take for GitHub README

Take these screenshots after running the simulator and dashboard.

1. **FastAPI Swagger page** at `http://localhost:8000/docs`
   - Shows professional API documentation.

2. **POST /api/v1/analyze response**
   - Use a prompt injection sample.
   - Capture risk score, decision, OWASP LLM mapping, MITRE ATLAS mapping.

3. **Streamlit dashboard overview** at `http://localhost:8501`
   - Capture incident count, finding count, blocked count, average risk.

4. **Findings by category chart**
   - Shows prompt injection, RAG poisoning, PII, tool abuse categories.

5. **Incident timeline**
   - Shows request received, RAG scanned, tool firewall checked, policy decision.

6. **Splunk export JSON**
   - Open `reports/splunk_export.json` or API `/api/v1/export/splunk`.

7. **Wazuh alert export**
   - Open `reports/wazuh_export.json`.

8. **RAG poisoning evidence**
   - Show `data/rag_samples/poisoned_policy.md` and the matching finding.

9. **Tool firewall policy**
   - Show `config/policies/tool_policy.yml` with role-based controls.

10. **Pytest passing result**
   - Run `pytest -q` and capture all tests passing.

