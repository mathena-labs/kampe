"""Machine-readable JSON report."""

from __future__ import annotations

import json

from kampe.models import Report


def render_json(report: Report) -> str:
    payload = report.model_dump(mode="json")
    payload["summary"] = report.counts()
    payload["summary"]["total"] = len(report.findings)
    payload["summary"]["configs"] = len(report.configs)
    payload["summary"]["tools"] = report.tool_count
    return json.dumps(payload, indent=2) + "\n"
