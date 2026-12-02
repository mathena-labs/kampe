"""The shipped examples are the demo and stay aligned with the docs."""

from __future__ import annotations

from pathlib import Path

from kampe.rules import load_rules
from kampe.scan import scan_files


def test_vulnerable_example_is_the_trifecta_demo():
    report = scan_files(
        [Path("examples/vulnerable-mcp.json")],
        targets=["examples/vulnerable-mcp.json"],
        strict=True,
        fail_on="high",
    )
    assert report.failed is True
    assert report.configs[0].agent == "research"
    ids = {finding.id for finding in report.findings}
    for required in (
        "KAMPE-COMBO-001",
        "KAMPE-COMBO-002",
        "KAMPE-COMBO-003",
        "KAMPE-COMBO-004",
        "KAMPE-PERM-001",
        "KAMPE-PERM-002",
        "KAMPE-PERM-003",
        "KAMPE-PERM-004",
        "KAMPE-PERM-005",
        "KAMPE-SECRET-002",
        "KAMPE-SECRET-003",
        "KAMPE-INJ-001",
        "KAMPE-INJ-002",
        "KAMPE-INJ-003",
        "KAMPE-INJ-004",
        "KAMPE-SUPPLY-001",
        "KAMPE-SUPPLY-002",
        "KAMPE-SHADOW-001",
    ):
        assert required in ids
    combo = next(finding for finding in report.findings if finding.id == "KAMPE-COMBO-001")
    assert 'agent "research"' in combo.headline
    assert "autoApprove is true" in " ".join(combo.evidence)


def test_sample_report_matches_the_renderer():
    from kampe.report import render_markdown

    report = scan_files(
        [Path("examples/vulnerable-mcp.json")],
        targets=["examples/vulnerable-mcp.json"],
        strict=True,
        fail_on="high",
    )
    expected = Path("examples/sample-report.md").read_text(encoding="utf-8")
    assert render_markdown(report) == expected


def test_readme_and_docs_list_every_check():
    readme = Path("README.md").read_text(encoding="utf-8")
    checks = Path("docs/checks.md").read_text(encoding="utf-8")
    for rule in load_rules():
        assert rule.id in readme
        assert rule.id in checks
    banner = Path("docs/assets/kampe-banner.png")
    assert banner.is_file()
    assert banner.read_bytes().startswith(b"\x89PNG")
    assert readme.startswith("![")
    for heading in (
        "## Why Kampe",
        "## What it checks",
        "## Install",
        "## Quick start",
        "## Use in GitHub Actions",
        "## Output formats",
        "## Exit codes",
        "## Configuration and custom rules",
        "## FAQ",
        "## Roadmap",
        "## Contributing",
        "## Security policy",
        "## License",
    ):
        assert heading in readme
    assert Path("CODE_OF_CONDUCT.md").is_file()
    assert Path(".github/PULL_REQUEST_TEMPLATE.md").is_file()
    assert Path(".github/ISSUE_TEMPLATE/new-rule.yml").is_file()
