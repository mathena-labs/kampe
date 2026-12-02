"""Tag servers with capabilities and filesystem scope. This is still a local read of the config."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from kampe.parse.model import ParsedConfig, ServerSpec
from kampe.rules import Catalog

_DIR_FLAGS = {
    "--allowed-dir",
    "--allowed-directory",
    "--allow-dir",
    "--root",
    "--path",
    "--cwd",
    "--directory",
}

_PATH_KEYS = {
    "alloweddirectories",
    "alloweddirs",
    "allowedpaths",
    "allowlist",
    "roots",
    "paths",
    "alloweddirectory",
    "root",
}

_CREDENTIAL_DIRS = (
    (".ssh", "~/.ssh"),
    (".aws", "~/.aws"),
    (".kube", "~/.kube"),
    ("gcloud", "gcloud config"),
)


def analyze(config: ParsedConfig, catalog: Catalog) -> None:
    for server in config.servers:
        _apply_catalog(server, catalog)
        server.scope_paths = _scope_paths(server)
        _apply_scope_capabilities(server)


def _apply_catalog(server: ServerSpec, catalog: Catalog) -> None:
    identity = " ".join(
        part for part in [server.name, server.command or "", *server.args, server.url or ""] if part
    )
    for entry in catalog.packages:
        if entry.regex.search(identity):
            server.capabilities.update(entry.capabilities)
    for tool in server.tools:
        for entry in catalog.tool_names:
            if entry.regex.search(tool.name):
                tool.capabilities.update(entry.capabilities)
                server.capabilities.update(entry.capabilities)


def _apply_scope_capabilities(server: ServerSpec) -> None:
    broad = [path for path in server.scope_paths if is_broad_path(path)]
    sensitive = sensitive_paths(server.scope_paths)
    if broad or "filesystem" in server.capabilities:
        server.capabilities.add("filesystem")
    if broad:
        server.capabilities.update({"filesystem_broad", "private_data", "credentials"})
    if sensitive:
        server.capabilities.update({"credentials", "private_data"})


def is_broad_path(path: str) -> bool:
    text = path.strip().strip('"').strip("'")
    if not text:
        return False
    normalized = text.replace("\\", "/")
    trimmed = normalized.rstrip("/") or "/"
    if trimmed in {"/", "~", "*"}:
        return True
    if re.fullmatch(r"[A-Za-z]:", normalized.rstrip("/")):
        return True
    if trimmed in {"/Users", "/home"}:
        return True
    if re.fullmatch(r"(?:[A-Za-z]:)?/(?:Users|home)/[^/]+", trimmed):
        return True
    return False


def sensitive_paths(paths: list[str]) -> list[str]:
    """Return credential locations that are inside the allowlist, without reading those directories."""
    if any(is_broad_path(path) for path in paths):
        return [label for _part, label in _CREDENTIAL_DIRS]
    found: list[str] = []
    for path in paths:
        normalized = path.replace("\\", "/").rstrip("/")
        parts = [part for part in normalized.split("/") if part]
        for needle, label in _CREDENTIAL_DIRS:
            if needle == "gcloud":
                if (
                    "gcloud" in parts
                    or ".config/gcloud" in normalized
                    or "/.config/gcloud" in f"/{normalized}"
                ):
                    if label not in found:
                        found.append(label)
                continue
            if needle in parts and label not in found:
                found.append(label)
    return found


def _scope_paths(server: ServerSpec) -> list[str]:
    paths: list[str] = []
    args = server.args
    index = 0
    while index < len(args):
        arg = args[index]
        flag, inline = _split_flag(arg)
        if flag in _DIR_FLAGS:
            if inline is not None:
                paths.append(inline)
            elif index + 1 < len(args):
                paths.append(args[index + 1])
                index += 2
                continue
        elif "filesystem" in server.capabilities and _looks_like_fs_path(arg):
            paths.append(arg)
        index += 1
    for key, value in server.extra.items():
        if _norm(key) in _PATH_KEYS:
            paths.extend(_string_values(value))
    for name, value in server.env.items():
        if _norm(name) in _PATH_KEYS and _looks_like_fs_path(value):
            paths.append(value)
    return paths


def _split_flag(arg: str) -> tuple[str, str | None]:
    if "=" in arg and arg.startswith("--"):
        flag, value = arg.split("=", 1)
        return flag.lower(), value
    return arg.lower(), None


def _looks_like_fs_path(value: str) -> bool:
    if "://" in value or value.startswith("@"):
        return False
    if value.startswith(("/", "~", "./", "../")):
        return True
    return bool(re.match(r"^[A-Za-z]:[\\/]", value))


def _string_values(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _norm(value: str) -> str:
    return "".join(char for char in value.lower() if char.isalnum())


def database_is_scoped(server: ServerSpec) -> bool:
    flags = {"--database", "--dbname", "--db", "--schema", "--role"}
    index = 0
    while index < len(server.args):
        flag, inline = _split_flag(server.args[index])
        if flag in flags:
            if inline:
                return True
            if index + 1 < len(server.args) and server.args[index + 1].strip():
                return True
        if server.args[index].endswith((".db", ".sqlite", ".sqlite3")):
            return True
        index += 1
    for key, value in server.extra.items():
        if _norm(key) in {"database", "databases", "alloweddatabases", "schema", "role"} and value:
            return True
    for candidate in [server.url, *server.args, *server.env.values()]:
        if not isinstance(candidate, str) or "://" not in candidate:
            continue
        parts = urlsplit(candidate)
        if parts.scheme.lower() not in {
            "postgres",
            "postgresql",
            "mysql",
            "mongodb",
            "mongodb+srv",
        }:
            continue
        if parts.path.strip("/"):
            return True
    return False


def has_constraint(server: ServerSpec, flags: list[str], keys: list[str]) -> bool:
    flag_set = {flag.lower() for flag in flags}
    key_set = {_norm(key) for key in keys}
    for arg in server.args:
        flag, inline = _split_flag(arg)
        if flag in flag_set:
            if inline is None or inline.strip():
                return True
    for key, value in server.extra.items():
        if _norm(key) in key_set and value not in (None, "", [], {}):
            return True
    for name, value in server.env.items():
        if _norm(name) in key_set and value.strip():
            return True
    return False
