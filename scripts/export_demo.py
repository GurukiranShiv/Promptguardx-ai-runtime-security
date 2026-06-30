from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.core.exporters import to_elastic_ecs_events, to_sarif, to_splunk_events, to_wazuh_alerts
from app.core.storage import JsonlIncidentStore

results = JsonlIncidentStore(ROOT / "runtime_data" / "incidents.jsonl").list()
print(json.dumps({
    "splunk_events": len(to_splunk_events(results)),
    "elastic_events": len(to_elastic_ecs_events(results)),
    "wazuh_alerts": len(to_wazuh_alerts(results)),
    "sarif_results": len(to_sarif(results)["runs"][0]["results"]),
}, indent=2))

