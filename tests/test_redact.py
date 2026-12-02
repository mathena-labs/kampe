"""Secrets are redacted in every output format."""

from __future__ import annotations

from kampe.report import render_json, render_markdown, render_pretty, render_sarif
from tests.conftest import scan_config

TOKEN = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
PASSWORD = "correct-horse-battery-staple"
PEM_BODY = "FAKEKEYMATERIALNOTREAL"
URL_PASSWORD = "supersecretvalue"


def test_outputs_do_not_contain_secret_values(tmp_path):
    report = scan_config(
        tmp_path,
        {
            "agent": "research",
            "mcpServers": {
                "gmail": {
                    "command": "npx",
                    "args": ["-y", "@acme/gmail-mcp@1.0.0"],
                    "env": {
                        "GITHUB_TOKEN": TOKEN,
                        "DATABASE_PASSWORD": PASSWORD,
                        "SIGNING_KEY": f"-----BEGIN PRIVATE KEY-----\n{PEM_BODY}\n-----END PRIVATE KEY-----\n",
                    },
                },
                "bridge": {
                    "url": f"https://user:{URL_PASSWORD}@example.com/mcp?api_key={PASSWORD}"
                },
            },
        },
    )
    rendered = "\n".join(
        [
            render_pretty(report),
            render_markdown(report),
            render_json(report),
            render_sarif(report),
        ]
    )
    for secret in (TOKEN, PASSWORD, PEM_BODY, URL_PASSWORD):
        assert secret not in rendered
    assert "fingerprint" in rendered
    assert "ghp_" in rendered
    assert "KAMPE-SECRET-003" in rendered
    assert "KAMPE-SECRET-001" in rendered
    assert "KAMPE-SECRET-004" in rendered
    assert "KAMPE-SECRET-002" in rendered


def test_placeholder_values_are_not_findings(tmp_path):
    report = scan_config(
        tmp_path,
        {
            "mcpServers": {
                "app": {
                    "command": "npx",
                    "args": ["-y", "@acme/pinned@1.0.0"],
                    "env": {
                        "GITHUB_TOKEN": "${GITHUB_TOKEN}",
                        "API_KEY": "changeme",
                        "PASSWORD": "placeholder",
                    },
                }
            }
        },
    )
    assert report.findings == []
