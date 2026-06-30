from __future__ import annotations

import json
from pathlib import Path
from typing import List

from app.models import AnalysisResult


class JsonlIncidentStore:
    def __init__(self, path: str | Path = "runtime_data/incidents.jsonl") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def save(self, result: AnalysisResult) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(result.model_dump_json() + "\n")

    def list(self) -> List[AnalysisResult]:
        if not self.path.exists():
            return []
        results = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                results.append(AnalysisResult.model_validate_json(line))
        return results

    def clear(self) -> None:
        self.path.write_text("", encoding="utf-8")

