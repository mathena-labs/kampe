"""Config discovery for project trees and per-user locations."""

from __future__ import annotations

import json

from kampe.discover import discover, is_config_path, user_config_paths
from kampe.scan import scan_files


def test_discovery_skips_dependencies_and_keeps_known_layouts(tmp_path):
    project = tmp_path / "app"
    files = [
        project / ".cursor" / "mcp.json",
        project / ".vscode" / "mcp.json",
        project / ".windsurf" / "mcp_config.json",
        project / "claude_desktop_config.json",
        project / ".mcp.json",
        project / ".claude" / "settings.json",
        project / "nested" / "mcp.json",
    ]
    for path in files:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({"mcpServers": {"notes": {"command": "true"}}}), encoding="utf-8"
        )
    ignored = project / "node_modules" / "pkg" / "mcp.json"
    ignored.parent.mkdir(parents=True)
    ignored.write_text("{}", encoding="utf-8")
    (project / "README.md").write_text("nope", encoding="utf-8")
    found = {path.relative_to(project).as_posix() for path in discover(project)}
    assert found == {
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".windsurf/mcp_config.json",
        "claude_desktop_config.json",
        ".mcp.json",
        ".claude/settings.json",
        "nested/mcp.json",
    }
    assert is_config_path(project / ".vscode" / "mcp.json")
    assert not is_config_path(project / "README.md")


def test_user_paths_follow_the_platform(tmp_path):
    darwin = user_config_paths(home=tmp_path, system="Darwin")
    windows = user_config_paths(home=tmp_path, system="Windows")
    linux = user_config_paths(home=tmp_path, system="Linux")
    assert any(
        path.name == "claude_desktop_config.json" and "Library" in path.as_posix()
        for path in darwin
    )
    assert any(
        "Claude" in path.parts and path.name == "claude_desktop_config.json" for path in windows
    )
    assert any(
        path.as_posix().endswith(".config/Claude/claude_desktop_config.json") for path in linux
    )
    assert any(path.name == "mcp.json" and ".cursor" in path.parts for path in linux)


def test_format_examples_parse_as_their_clients():
    root = "examples/formats/workspace"
    expected = {
        f"{root}/.cursor/mcp.json": "cursor",
        f"{root}/.vscode/mcp.json": "vscode",
        f"{root}/.windsurf/mcp_config.json": "windsurf",
        f"{root}/claude_desktop_config.json": "claude_desktop",
        f"{root}/.mcp.json": "mcp_json",
        f"{root}/.claude/settings.json": "claude_code",
    }
    from pathlib import Path

    paths = [Path(path) for path in expected]
    report = scan_files(paths, targets=[root], strict=True, fail_on="high")
    formats = {config.path: config.format for config in report.configs}
    assert formats == expected
    assert report.findings == []
    assert report.failed is False
