"""Parsed configs. These stay inside the scanner; the public report is a separate model."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ToolSpec:
    name: str
    description: str = ""
    description_url: str | None = None
    capabilities: set[str] = field(default_factory=set)


@dataclass
class ServerSpec:
    name: str
    command: str | None
    args: list[str]
    env: dict[str, str]
    url: str | None
    headers: dict[str, str]
    tools: list[ToolSpec]
    pointer: str
    extra: dict
    capabilities: set[str] = field(default_factory=set)
    scope_paths: list[str] = field(default_factory=list)
    auto_approve: bool = False


@dataclass
class ParsedConfig:
    path: str
    format: str
    agent: str
    servers: list[ServerSpec]
    approval_evidence: list[str]
    raw: dict
    source_text: str

    @property
    def tool_count(self) -> int:
        return sum(len(server.tools) for server in self.servers)
