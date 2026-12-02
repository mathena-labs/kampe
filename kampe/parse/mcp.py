"""Parse Claude Desktop, Cursor, VS Code, Windsurf, Claude Code, and generic MCP configs."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import yaml

from kampe.parse.jsonc import strip_jsonc
from kampe.parse.model import ParsedConfig, ServerSpec, ToolSpec

_MAX_BYTES = 2_000_000

_APPROVAL_KEYS = {
    "autoapprove",
    "alwaysallow",
    "yolo",
    "dangerouslyskippermissions",
    "approvalbypass",
    "skipapproval",
}

_BYPASS_WORDS = {
    "true",
    "yes",
    "1",
    "yolo",
    "bypass",
    "all",
    "*",
    "bypasspermissions",
    "dontask",
}

_BYPASS_ARGS = {
    "--yolo",
    "--auto-approve",
    "--dangerously-skip-permissions",
}


class ParseError(Exception):
    """The file was a candidate config but could not be read as MCP JSON or YAML."""


def parse_file(path: Path) -> ParsedConfig:
    if not path.is_file():
        raise ParseError(f"not a file: {path}")
    size = path.stat().st_size
    if size > _MAX_BYTES:
        raise ParseError(f"file is larger than {_MAX_BYTES} bytes; Kampe only reads config files")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ParseError("file is not UTF-8 text") from exc
    document = _load_document(path, text)
    if not isinstance(document, dict):
        raise ParseError("config must be a JSON or YAML object")
    display = _display_path(path)
    agent = _agent_name(document, path)
    servers, server_key = _servers_from(document)
    if not servers:
        raise ParseError("no MCP servers found")
    approval = _collect_approval(document, servers)
    return ParsedConfig(
        path=display,
        format=_detect_format(path, document, server_key),
        agent=agent,
        servers=servers,
        approval_evidence=approval,
        raw=document,
        source_text=text,
    )


def _load_document(path: Path, text: str) -> object:
    suffix = path.suffix.lower()
    if suffix in {".yml", ".yaml"}:
        loaded = yaml.safe_load(text)
        return {} if loaded is None else loaded
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            return json.loads(strip_jsonc(text))
        except json.JSONDecodeError as exc:
            raise ParseError(f"invalid JSON: {exc.msg}") from exc


def _display_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _agent_name(document: dict, path: Path) -> str:
    for key in ("agent", "agentName", "agent_name"):
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    stem = path.stem
    generic = {
        "mcp",
        ".mcp",
        "mcp_config",
        "claude_desktop_config",
        "settings",
        "settings.local",
        "cline_mcp_settings",
    }
    if stem in generic:
        parent = path.parent.name
        if parent.startswith("."):
            parent = path.parent.parent.name or parent.lstrip(".")
        return parent or stem
    return stem


def _detect_format(path: Path, document: dict, server_key: str) -> str:
    parts = [part.lower() for part in path.parts]
    part_set = set(parts)
    name = path.name.lower()
    if name == "claude_desktop_config.json":
        return "claude_desktop"
    if ".cursor" in part_set:
        return "cursor"
    if any(part in {".windsurf", "windsurf"} or "codeium" in part for part in parts):
        return "windsurf"
    if ".claude" in part_set or name == ".claude.json":
        return "claude_code"
    if any("continue" in part for part in parts):
        return "continue"
    if ".vscode" in part_set or (
        server_key == "servers" and "mcpservers" not in {key.lower() for key in document}
    ):
        return "vscode"
    if server_key == "context_servers":
        return "zed"
    return "mcp_json"


def _servers_from(document: dict) -> tuple[list[ServerSpec], str]:
    for key in ("mcpServers", "servers", "context_servers"):
        block = document.get(key)
        if isinstance(block, dict):
            return _servers_from_mapping(block, f"/{key}"), key
        if isinstance(block, list):
            return _servers_from_list(block, f"/{key}"), key
    nested = document.get("mcp")
    if isinstance(nested, dict):
        block = nested.get("servers") or nested.get("mcpServers")
        if isinstance(block, dict):
            return _servers_from_mapping(block, "/mcp/servers"), "mcp.servers"
    if _looks_like_server(document):
        return [_coerce_server("server", document, "/")], "server"
    return [], ""


def _servers_from_mapping(block: dict, pointer: str) -> list[ServerSpec]:
    servers: list[ServerSpec] = []
    for name, raw in block.items():
        if isinstance(raw, dict):
            servers.append(_coerce_server(str(name), raw, f"{pointer}/{_escape(str(name))}"))
    return servers


def _servers_from_list(block: list, pointer: str) -> list[ServerSpec]:
    servers: list[ServerSpec] = []
    for index, raw in enumerate(block):
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or raw.get("id") or f"server-{index + 1}")
        servers.append(_coerce_server(name, raw, f"{pointer}/{index}"))
    return servers


def _looks_like_server(raw: dict) -> bool:
    return any(key in raw for key in ("command", "url", "serverUrl", "args"))


def _coerce_server(name: str, raw: dict, pointer: str) -> ServerSpec:
    command, args = _command_and_args(raw)
    url = raw.get("url") or raw.get("serverUrl") or raw.get("baseUrl")
    headers = raw.get("headers") or raw.get("httpHeaders") or {}
    tools = _tools(raw.get("tools"), name)
    evidence = _approval_evidence(raw)
    arg_evidence = _arg_approval(args)
    if arg_evidence:
        evidence = evidence or arg_evidence
    return ServerSpec(
        name=name,
        command=command,
        args=args,
        env=_env(raw),
        url=str(url) if isinstance(url, str) else None,
        headers=_string_dict(headers),
        tools=tools,
        pointer=pointer,
        extra=raw,
        auto_approve=evidence is not None,
    )


def _command_and_args(raw: dict) -> tuple[str | None, list[str]]:
    command = raw.get("command")
    args = raw.get("args") if "args" in raw else raw.get("arguments")
    if isinstance(command, dict):
        cmd = command.get("path") or command.get("command") or command.get("cmd")
        nested_args = command.get("args") if "args" in command else command.get("arguments")
        return (str(cmd) if cmd else None), _string_list(
            nested_args if nested_args is not None else args
        )
    if isinstance(command, str):
        if args:
            return command, _string_list(args)
        try:
            parts = shlex.split(command, posix=True)
        except ValueError:
            return command, []
        if len(parts) > 1:
            return parts[0], parts[1:]
        return command, []
    return None, _string_list(args)


def _env(raw: dict) -> dict[str, str]:
    merged: dict[str, str] = {}
    for key in ("env", "environment"):
        block = raw.get(key)
        merged.update(_string_dict(block))
    return merged


def _tools(value: object, server_name: str) -> list[ToolSpec]:
    if not isinstance(value, list):
        return []
    tools: list[ToolSpec] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            tools.append(ToolSpec(name=item.strip()))
            continue
        if isinstance(item, dict) and item.get("name"):
            description = item.get("description") or ""
            remote = (
                item.get("descriptionUrl")
                or item.get("description_url")
                or item.get("descriptionURL")
            )
            tools.append(
                ToolSpec(
                    name=str(item["name"]),
                    description=description if isinstance(description, str) else "",
                    description_url=str(remote) if isinstance(remote, str) else None,
                )
            )
    # server_name is accepted so callers can group tools; the spec stores the name on the server.
    _ = server_name
    return tools


def _collect_approval(document: dict, servers: list[ServerSpec]) -> list[str]:
    evidence: list[str] = []
    top = _approval_evidence(document)
    if top:
        evidence.append(top)
    permissions = document.get("permissions")
    if isinstance(permissions, dict):
        bypass = _permissions_bypass(permissions)
        if bypass:
            evidence.append(bypass)
    for server in servers:
        server_evidence = _approval_evidence(server.extra)
        if server_evidence and server_evidence not in evidence:
            evidence.append(f"{server.name}: {server_evidence}")
            server.auto_approve = True
        arg_evidence = _arg_approval(server.args)
        if arg_evidence and arg_evidence not in evidence:
            evidence.append(f"{server.name}: {arg_evidence}")
            server.auto_approve = True
    if top or any(item.startswith("permissions.") for item in evidence):
        for server in servers:
            server.auto_approve = True
    return evidence


def _approval_evidence(block: dict) -> str | None:
    for key, value in block.items():
        if _norm(key) not in _APPROVAL_KEYS:
            continue
        if value is True:
            return f"{key} is true"
        if isinstance(value, str) and value.strip().lower() in _BYPASS_WORDS:
            return f"{key} is {value.strip()}"
        if isinstance(value, list) and value:
            return f"{key} lists {len(value)} entries"
        if isinstance(value, dict) and value:
            return f"{key} is set"
    return None


def _permissions_bypass(permissions: dict) -> str | None:
    for key in ("defaultMode", "default_mode", "mode"):
        mode = permissions.get(key)
        if isinstance(mode, str) and _norm(mode) in _BYPASS_WORDS:
            return f"permissions.{key} is {mode}"
    allow = permissions.get("allow")
    if isinstance(allow, list):
        for item in allow:
            if isinstance(item, str) and item.strip() in {"*", "mcp__*", "mcp__**"}:
                return f"permissions.allow includes {item}"
    return None


def _arg_approval(args: list[str]) -> str | None:
    for arg in args:
        lowered = arg.lower()
        if lowered in _BYPASS_ARGS:
            return f"argument {arg}"
        for prefix in ("--approval-mode=", "--permission-mode="):
            if lowered.startswith(prefix):
                value = arg.split("=", 1)[1]
                if _norm(value) in _BYPASS_WORDS:
                    return f"argument {arg}"
    return None


def _string_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    return []


def _string_dict(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    result: dict[str, str] = {}
    for key, item in value.items():
        if isinstance(item, str):
            result[str(key)] = item
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            result[str(key)] = str(item)
    return result


def _norm(value: str) -> str:
    return "".join(char for char in value.lower() if char.isalnum())


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")
