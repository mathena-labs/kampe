"""Shared scan helpers."""

from __future__ import annotations

import json
from pathlib import Path

from kampe.scan import scan_files


def write_config(directory: Path, body: dict, name: str = "mcp.json") -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def scan_config(directory: Path, body: dict, name: str = "mcp.json"):
    path = write_config(directory, body, name)
    return scan_files([path], targets=[name], strict=True, fail_on="none")


def finding_ids(report) -> set[str]:
    return {finding.id for finding in report.findings}
