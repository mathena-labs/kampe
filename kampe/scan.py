"""Scan orchestration. Read files, run checks, scrub secrets, return a report."""

from __future__ import annotations

from pathlib import Path

from kampe import __version__
from kampe.checks import run_checks
from kampe.discover import discover, discover_default
from kampe.models import ConfigSummary, Diagnostic, Report, meets_threshold, parse_severity
from kampe.parse import ParseError, parse_file
from kampe.redact import Vault, scrub_patterns
from kampe.rules import load_catalog, load_rules, token_regexes

_SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


class ScanError(Exception):
    """A problem that should exit 1, before a report exists."""


def collect_targets(
    path: Path | None = None,
    configs: list[Path] | None = None,
    *,
    include_user: bool = True,
) -> tuple[list[Path], list[str], bool]:
    """Return paths, display targets, and whether parse misses are strict.

    Strict mode is for an explicit file. A directory discovery skips files that
    simply are not MCP configs.
    """
    if configs:
        missing = [item for item in configs if not item.is_file()]
        if missing:
            names = ", ".join(str(item) for item in missing)
            raise ScanError(f"config not found: {names}")
        return list(configs), [str(item) for item in configs], True
    if path is None:
        found = discover_default() if include_user else discover(Path.cwd())
        return found, ["."], False
    if not path.exists():
        raise ScanError(f"path not found: {path}")
    if path.is_file():
        return [path], [str(path)], True
    return discover(path), [str(path)], False


def scan_files(
    paths: list[Path],
    *,
    targets: list[str],
    strict: bool,
    fail_on: str = "high",
) -> Report:
    threshold = parse_severity(fail_on)
    rules = load_rules()
    catalog = load_catalog()
    vault = Vault()
    summaries: list[ConfigSummary] = []
    findings = []
    diagnostics: list[Diagnostic] = []
    for path in paths:
        try:
            parsed = parse_file(path)
        except ParseError as exc:
            message = str(exc)
            if not strict and message == "no MCP servers found":
                continue
            diagnostics.append(Diagnostic(path=_display(path), message=message))
            continue
        summaries.append(
            ConfigSummary(
                path=parsed.path,
                format=parsed.format,
                agent=parsed.agent,
                servers=[server.name for server in parsed.servers],
                tool_count=parsed.tool_count,
            )
        )
        findings.extend(run_checks(parsed, rules, catalog, vault))
    findings.sort(
        key=lambda item: (
            -_SEVERITY_ORDER[item.severity.value],
            item.id,
            item.location.path,
            item.headline,
        )
    )
    failed = any(meets_threshold(item.severity, threshold) for item in findings)
    report = Report(
        version=__version__,
        targets=targets,
        configs=summaries,
        findings=findings,
        diagnostics=diagnostics,
        fail_on=fail_on,
        failed=failed,
    )
    return _scrub(report, vault)


def _scrub(report: Report, vault: Vault) -> Report:
    regexes = token_regexes()
    payload = _scrub_value(report.model_dump(mode="json"), vault, regexes)
    return Report.model_validate(payload)


def _scrub_value(value, vault: Vault, regexes):
    if isinstance(value, str):
        return scrub_patterns(vault.scrub(value), regexes)
    if isinstance(value, list):
        return [_scrub_value(item, vault, regexes) for item in value]
    if isinstance(value, dict):
        return {key: _scrub_value(item, vault, regexes) for key, item in value.items()}
    return value


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()
