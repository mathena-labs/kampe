"""CLI exit codes, explain, and report files."""

from __future__ import annotations

import json
from pathlib import Path

from kampe.cli import app
from typer.testing import CliRunner

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "kampe 0.1.0" in result.stdout


def test_rules_list_and_explain():
    listed = runner.invoke(app, ["rules", "list"])
    assert listed.exit_code == 0
    assert "KAMPE-COMBO-001" in listed.stdout
    assert "23 checks" in listed.stdout
    explained = runner.invoke(app, ["explain", "kampe-combo-001"])
    assert explained.exit_code == 0
    assert "Lethal trifecta" in explained.stdout
    assert "Fix:" in explained.stdout
    missing = runner.invoke(app, ["explain", "KAMPE-NOPE-999"])
    assert missing.exit_code == 1


def test_vulnerable_example_exits_2_and_clean_example_exits_0():
    bad = runner.invoke(
        app, ["scan", "examples/vulnerable-mcp.json", "--no-write", "--fail-on", "high"]
    )
    assert bad.exit_code == 2
    assert "KAMPE-COMBO-001" in bad.stdout
    assert "lethal trifecta" in bad.stdout
    assert "ghp_0123456789abcdefghijklmnopqrstuvwxyz" not in bad.stdout
    clean = runner.invoke(
        app, ["scan", "examples/clean-mcp.json", "--no-write", "--fail-on", "high"]
    )
    assert clean.exit_code == 0
    assert "No findings." in clean.stdout


def test_examples_directory_reports_the_trifecta():
    result = runner.invoke(
        app, ["scan", "examples", "--no-write", "--format", "json", "--fail-on", "none"]
    )
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    ids = {finding["id"] for finding in payload["findings"]}
    assert "KAMPE-COMBO-001" in ids
    assert "KAMPE-PERM-002" in ids
    assert "KAMPE-SECRET-003" in ids
    assert "KAMPE-SUPPLY-001" in ids
    assert all(
        "vulnerable-mcp.json" in finding["location"]["path"] for finding in payload["findings"]
    )
    assert payload["failed"] is False


def test_sarif_and_markdown_files(tmp_path: Path):
    sarif = tmp_path / "kampe.sarif"
    markdown = tmp_path / "kampe-report.md"
    result = runner.invoke(
        app,
        [
            "scan",
            "examples/vulnerable-mcp.json",
            "--no-write",
            "--fail-on",
            "none",
            "--sarif",
            str(sarif),
            "--markdown",
            str(markdown),
        ],
    )
    assert result.exit_code == 0
    document = json.loads(sarif.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    assert document["runs"][0]["tool"]["driver"]["name"] == "Kampe"
    rule_ids = {rule["id"] for rule in document["runs"][0]["tool"]["driver"]["rules"]}
    assert "KAMPE-COMBO-001" in rule_ids
    result_ids = {item["ruleId"] for item in document["runs"][0]["results"]}
    assert "KAMPE-COMBO-001" in result_ids
    text = markdown.read_text(encoding="utf-8")
    assert "# Kampe report" in text
    assert "Lethal trifecta" in text
    assert "ghp_0123456789abcdefghijklmnopqrstuvwxyz" not in text
    assert "not-a-real-key-value-123" not in text


def test_missing_path_is_a_tool_error():
    result = runner.invoke(app, ["scan", "does-not-exist", "--no-write"])
    assert result.exit_code == 1
    assert "path not found" in result.stderr


def test_bad_fail_on_is_a_tool_error():
    result = runner.invoke(
        app, ["scan", "examples/clean-mcp.json", "--no-write", "--fail-on", "nope"]
    )
    assert result.exit_code == 1


def test_scanner_source_does_not_import_network_clients():
    root = Path("kampe")
    banned = ("httpx", "requests", "aiohttp", "urllib.request", "http.client", "socket")
    for path in root.rglob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if stripped.startswith(("import ", "from ")):
                for name in banned:
                    assert name not in stripped, f"{path} imports {name}"
