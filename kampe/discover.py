"""Find MCP and agent config files on disk. Never opens a network connection."""

from __future__ import annotations

import os
from pathlib import Path

CONFIG_NAMES = {
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
}

RELATIVE_SUFFIXES = (
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".windsurf/mcp.json",
    ".windsurf/mcp_config.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/mcp.json",
    ".continue/mcp.json",
)

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "site-packages",
    ".eggs",
}

_MAX_DEPTH = 8


def is_config_path(path: Path) -> bool:
    name = path.name
    # `mcp.json`, `.mcp.json`, `vulnerable-mcp.json`, and `mcp_config.json`.
    if name in CONFIG_NAMES or name.endswith("mcp.json") or name.endswith("mcp_config.json"):
        return True
    posix = path.as_posix()
    return any(posix.endswith(suffix) for suffix in RELATIVE_SUFFIXES)


def discover(root: Path) -> list[Path]:
    """Return config files under root. root may be a file or a directory."""
    if root.is_file():
        return [root]
    if not root.is_dir():
        return []
    found: list[Path] = []
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        try:
            depth = len(current.resolve().relative_to(root_resolved).parts)
        except ValueError:
            depth = 0
        dirnames[:] = [
            name for name in dirnames if name not in SKIP_DIRS and not name.endswith(".egg-info")
        ]
        if depth >= _MAX_DEPTH:
            dirnames[:] = []
        for filename in filenames:
            path = current / filename
            if is_config_path(path):
                found.append(path)
    return sorted(found)


def user_config_paths(home: Path | None = None, system: str | None = None) -> list[Path]:
    """Well-known per-user config locations. Missing files are included; callers filter."""
    import platform

    home = home or Path.home()
    system = system or platform.system()
    # os.name is posix/nt. Prefer platform.system when the caller passes it.
    paths = [
        home / ".cursor" / "mcp.json",
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".claude" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".continue" / "mcp.json",
    ]
    if system == "Darwin":
        paths.extend(
            [
                home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
                home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
                home
                / "Library"
                / "Application Support"
                / "Cursor"
                / "User"
                / "globalStorage"
                / "mcp.json",
            ]
        )
    elif system in {"Windows", "nt"}:
        appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        paths.extend(
            [
                appdata / "Claude" / "claude_desktop_config.json",
                appdata / "Code" / "User" / "mcp.json",
                appdata / "Cursor" / "User" / "globalStorage" / "mcp.json",
            ]
        )
    else:
        paths.extend(
            [
                home / ".config" / "Claude" / "claude_desktop_config.json",
                home / ".config" / "Code" / "User" / "mcp.json",
                home / ".config" / "Cursor" / "User" / "globalStorage" / "mcp.json",
            ]
        )
    return paths


def discover_default(
    cwd: Path | None = None, home: Path | None = None, system: str | None = None
) -> list[Path]:
    """Scan the working directory and existing user-level configs."""
    import platform

    cwd = cwd or Path.cwd()
    paths = discover(cwd)
    system_name = system or platform.system()
    for candidate in user_config_paths(home=home, system=system_name):
        if candidate.is_file() and candidate not in paths:
            paths.append(candidate)
    return paths
