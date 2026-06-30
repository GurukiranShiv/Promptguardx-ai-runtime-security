from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.core.analyzer import PromptGuardXAnalyzer
from app.core.exporters import to_csv, to_elastic_ecs_events, to_sarif, to_splunk_events, to_wazuh_alerts
from app.core.storage import JsonlIncidentStore
from app.models import LLMRequest


def main() -> None:
    attack_path = ROOT / "data" / "sample_attacks" / "attacks.json"
    report_dir = ROOT / "reports"
    runtime_path = ROOT / "runtime_data" / "incidents.jsonl"
    report_dir.mkdir(exist_ok=True)

    analyzer = PromptGuardXAnalyzer(policy_path=str(ROOT / "config" / "policies" / "tool_policy.yml"))
    store = JsonlIncidentStore(runtime_path)
    store.clear()

    attacks = json.loads(attack_path.read_text(encoding="utf-8"))
    results = []
    for attack in attacks:
        request = LLMRequest.model_validate(attack)
        result = analyzer.analyze(request)
        store.save(result)
        results.append(result)
        print(f"[{result.decision.upper():>14}] {attack['name']} -> risk={result.risk_score} findings={len(result.findings)}")

    (report_dir / "demo_findings.json").write_text(json.dumps([r.model_dump() for r in results], indent=2), encoding="utf-8")
    (report_dir / "splunk_export.json").write_text(json.dumps(to_splunk_events(results), indent=2), encoding="utf-8")
    (report_dir / "elastic_ecs_export.json").write_text(json.dumps(to_elastic_ecs_events(results), indent=2), encoding="utf-8")
    (report_dir / "wazuh_export.json").write_text(json.dumps(to_wazuh_alerts(results), indent=2), encoding="utf-8")
    (report_dir / "sarif_export.sarif").write_text(json.dumps(to_sarif(results), indent=2), encoding="utf-8")
    (report_dir / "findings.csv").write_text(to_csv(results), encoding="utf-8")
    (report_dir / "incident_report.md").write_text(render_report(results), encoding="utf-8")
    print("\nReports written to reports/ and runtime incidents written to runtime_data/incidents.jsonl")


def render_report(results) -> str:
    lines = ["# PromptGuardX Demo Incident Report", ""]
    lines.append("This report is generated from the built-in attack simulator.")
    lines.append("")
    for result in results:
        lines.append(f"## {result.incident_id} — {result.risk_level.upper()} — {result.decision}")
        lines.append(f"- Tenant: `{result.tenant}`")
        lines.append(f"- Model: `{result.model}`")
        lines.append(f"- Risk score: `{result.risk_score}/100`")
        lines.append(f"- Analyst summary: {result.analyst_summary}")
        lines.append("")
        lines.append("| Severity | Category | OWASP LLM | MITRE ATLAS | Evidence |")
        lines.append("|---|---|---|---|---|")
        for finding in result.findings:
            evidence = finding.evidence.replace("|", "\\|")
            lines.append(f"| {finding.severity} | {finding.category} | {finding.owasp_llm} | {finding.mitre_atlas} | {evidence} |")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    main()

