"""Load the YAML rule pack and the capability catalog."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from kampe.models import Severity

_RULE_FILES = (
    "secrets.yml",
    "permissions.yml",
    "injection.yml",
    "combinations.yml",
    "supply_chain.yml",
)


class Rule(BaseModel):
    """One check. Extra keys are the detect-kind parameters from YAML."""

    model_config = ConfigDict(extra="allow")

    id: str
    title: str
    severity: Severity
    category: str
    detect: str
    summary: str
    fix: str
    why: str = ""

    def param(self, key: str, default: object = None) -> object:
        extra = self.model_extra or {}
        if key in extra:
            return extra[key]
        return default


@dataclass(frozen=True)
class CapPattern:
    label: str
    regex: re.Pattern[str]
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class Catalog:
    packages: tuple[CapPattern, ...]
    tool_names: tuple[CapPattern, ...]


def rules_dir() -> Path:
    """Prefer rules bundled inside the package, then the repo checkout."""
    here = Path(__file__).resolve().parent
    candidates = [here / "rules", here.parent / "rules"]
    for candidate in candidates:
        if (candidate / "secrets.yml").is_file():
            return candidate
    searched = ", ".join(str(path) for path in candidates)
    raise FileNotFoundError(f"Kampe rules not found. Looked in: {searched}")


def _load_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a mapping")
    return data


@lru_cache(maxsize=1)
def load_rules() -> tuple[Rule, ...]:
    directory = rules_dir()
    rules: list[Rule] = []
    for name in _RULE_FILES:
        path = directory / name
        document = _load_yaml(path)
        for raw in document.get("rules", []):
            rules.append(Rule.model_validate(raw))
    ids = [rule.id for rule in rules]
    duplicates = {rule_id for rule_id in ids if ids.count(rule_id) > 1}
    if duplicates:
        raise ValueError(f"duplicate rule ids: {', '.join(sorted(duplicates))}")
    return tuple(rules)


@lru_cache(maxsize=1)
def load_catalog() -> Catalog:
    document = _load_yaml(rules_dir() / "catalog.yml")

    def compile_entries(key: str) -> tuple[CapPattern, ...]:
        compiled: list[CapPattern] = []
        for item in document.get(key, []):
            compiled.append(
                CapPattern(
                    label=str(item.get("label") or item.get("pattern")),
                    regex=re.compile(str(item["pattern"])),
                    capabilities=tuple(item.get("capabilities") or []),
                )
            )
        return tuple(compiled)

    return Catalog(packages=compile_entries("packages"), tool_names=compile_entries("tool_names"))


def token_regexes(rules: tuple[Rule, ...] | None = None) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for rule in rules or load_rules():
        if rule.detect != "token_shapes":
            continue
        shapes = rule.param("shapes", [])
        if not isinstance(shapes, list):
            continue
        for shape in shapes:
            if isinstance(shape, dict) and "regex" in shape:
                compiled.append(re.compile(str(shape["regex"])))
    for rule in rules or load_rules():
        if rule.detect == "private_key":
            compiled.append(re.compile(str(rule.param("regex"))))
    return compiled


def rule_by_id(rule_id: str) -> Rule | None:
    wanted = rule_id.strip().upper()
    for rule in load_rules():
        if rule.id.upper() == wanted:
            return rule
    return None
