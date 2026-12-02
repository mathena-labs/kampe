"""Redaction helpers. Callers may see a secret while matching; output must not."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

# Query and header names that carry credentials even when the value is not a known prefix.
SENSITIVE_QUERY_NAMES = {
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "api-key",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "sig",
    "signature",
    "jwt",
    "private_key",
    "client_secret",
    "bearer",
    "session",
    "sessionid",
    "credential",
    "credentials",
}

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-auth",
    "cookie",
    "set-cookie",
}

_PLACEHOLDER_VALUES = {
    "",
    "null",
    "none",
    "undefined",
    "changeme",
    "change-me",
    "change_me",
    "password",
    "secret",
    "token",
    "todo",
    "fixme",
    "xxx",
    "xxxx",
    "xxxxx",
    "your-token",
    "your_token",
    "your-api-key",
    "your_api_key",
    "replace-me",
    "replace_me",
    "placeholder",
    "dummy",
    "example",
    "test",
    "redacted",
    "***",
    "insert-token",
    "insert_token",
}


class Vault:
    """In-memory set of secret strings that must be stripped from every output."""

    def __init__(self) -> None:
        self.values: set[str] = set()

    def add(self, value: str | None) -> None:
        if not value:
            return
        text = value.strip()
        if len(text) < 8:
            return
        self.values.add(text)

    def scrub(self, text: str) -> str:
        redacted = text
        for secret in sorted(self.values, key=len, reverse=True):
            if secret and secret in redacted:
                redacted = redacted.replace(secret, "***")
        return redacted


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def is_placeholder(value: str) -> bool:
    text = value.strip()
    if len(text) < 8:
        return True
    lowered = text.lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    if re.fullmatch(r"x{3,}|\*{3,}|\.{3,}", lowered):
        return True
    if re.fullmatch(r"<[^>]+>|\{[^}]+\}", text):
        return True
    if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", text):
        return True
    if any(
        word in lowered
        for word in (
            "changeme",
            "replace-me",
            "replace_me",
            "your-token",
            "your_token",
            "placeholder",
            "insert-token",
        )
    ):
        return True
    if lowered.startswith(("example", "fake-token", "dummy")):
        return True
    return False


def looks_like_path_or_reference(value: str) -> bool:
    text = value.strip()
    if text.startswith(("https://", "http://", "/", "~", "./", "../")):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", text):
        return True
    return False


def sensitive_query(name: str) -> bool:
    return (
        name.strip().lower().replace("-", "_")
        in {n.replace("-", "_") for n in SENSITIVE_QUERY_NAMES}
        or name.strip().lower() in SENSITIVE_QUERY_NAMES
    )


def sensitive_header(name: str) -> bool:
    return name.strip().lower() in SENSITIVE_HEADER_NAMES


def redact_url(url: str, token_regexes: list[re.Pattern[str]] | None = None) -> str:
    """Return a URL safe to print. Userinfo and credential query values are removed."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "***"
    host = parts.hostname or ""
    netloc = host
    if parts.port:
        netloc = f"{host}:{parts.port}"
    if parts.username or parts.password:
        netloc = f"***:***@{netloc}"
    query_pairs: list[str] = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if sensitive_query(key) or _value_matches_any(value, token_regexes or []):
            query_pairs.append(f"{key}=***")
        else:
            query_pairs.append(f"{key}={value}")
    return urlunsplit((parts.scheme, netloc, parts.path, "&".join(query_pairs), ""))


def _value_matches_any(value: str, regexes: list[re.Pattern[str]]) -> bool:
    return any(regex.search(value) for regex in regexes)


def scrub_patterns(text: str, regexes: list[re.Pattern[str]]) -> str:
    redacted = text
    for regex in regexes:
        redacted = regex.sub("***", redacted)
    redacted = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
        "***",
        redacted,
    )
    return redacted
