"""Command-line interface.

Defensive use only. Kampe reads config files on disk. It does not connect to
MCP servers, send payloads, or call an LLM.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from kampe import __version__
from kampe.models import parse_severity
from kampe.report import render, render_markdown, render_sarif
from kampe.rules import load_rules, rule_by_id
from kampe.scan import ScanError, collect_targets, scan_files

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help=(
        "Ward the tools your agent can touch, and what they can do together.\n\n"
        "Defensive use only. Kampe is a read-only audit of MCP and agent tool "
        "configs. It does not connect to servers, exploit tools, or call an LLM."
    ),
)
rules_app = typer.Typer(help="Inspect the built-in check pack.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")


def _emit(rendered: str, output_format: str) -> None:
    """Color severity labels on a terminal. Pipes and files stay plain text."""
    if output_format != "pretty" or not sys.stdout.isatty():
        typer.echo(rendered, nl=False)
        return
    console = Console()
    styles = {
        "CRITICAL": "bold red",
        "HIGH": "bold yellow",
        "MEDIUM": "cyan",
        "LOW": "dim",
        "INFO": "dim",
        "WARN": "bold yellow",
    }
    lines = rendered.splitlines()
    for index, line in enumerate(lines):
        style = None
        for prefix, candidate in styles.items():
            if line.startswith(prefix):
                style = candidate
                break
        console.print(
            line,
            style=style,
            highlight=False,
            markup=False,
            end="\n" if index < len(lines) - 1 or rendered.endswith("\n") else "",
        )


def _version(value: bool) -> None:
    if value:
        typer.echo(f"kampe {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", "-V", callback=_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    """Kampe scans MCP configs locally."""


@app.command()
def scan(
    path: Annotated[
        Path | None,
        typer.Argument(
            help="File or directory to scan. Defaults to the current directory and known user configs."
        ),
    ] = None,
    config: Annotated[
        list[Path] | None,
        typer.Option("--config", "-c", help="Scan this config file. Repeatable. Skips discovery."),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="pretty, json, markdown, or sarif."),
    ] = "pretty",
    out: Annotated[
        Path | None,
        typer.Option(
            "--out", "-o", help="Write the selected format to this file as well as stdout."
        ),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit 2 at this severity or above: critical, high, medium, low, info, none.",
        ),
    ] = "high",
    no_write: Annotated[
        bool,
        typer.Option("--no-write", help="Do not write kampe-report.md and kampe.sarif."),
    ] = False,
    sarif: Annotated[
        Path | None,
        typer.Option("--sarif", help="Also write a SARIF report to this path."),
    ] = None,
    markdown: Annotated[
        Path | None,
        typer.Option("--markdown", help="Also write a Markdown report to this path."),
    ] = None,
) -> None:
    """Scan MCP and agent tool configs."""
    try:
        parse_severity(fail_on)
        paths, targets, strict = collect_targets(path, config)
        report = scan_files(paths, targets=targets, strict=strict, fail_on=fail_on)
        rendered = render(report, output_format)
    except (ScanError, ValueError) as exc:
        typer.echo(f"kampe: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _emit(rendered, output_format)
    if out is not None:
        out.write_text(rendered, encoding="utf-8")
    if markdown is not None:
        markdown.write_text(render_markdown(report), encoding="utf-8")
    if sarif is not None:
        sarif.write_text(render_sarif(report), encoding="utf-8")
    if (
        not no_write
        and output_format == "pretty"
        and out is None
        and markdown is None
        and sarif is None
    ):
        Path("kampe-report.md").write_text(render_markdown(report), encoding="utf-8")
        Path("kampe.sarif").write_text(render_sarif(report), encoding="utf-8")
        typer.echo("Wrote kampe-report.md    kampe.sarif", err=True)
    if paths and not report.configs and report.diagnostics and strict:
        raise typer.Exit(code=1)
    if report.failed:
        raise typer.Exit(code=2)


@rules_app.command("list")
def rules_list() -> None:
    """List every check id."""
    rules = load_rules()
    for rule in rules:
        typer.echo(f"{rule.id:<18} {rule.severity.value:<10} {rule.category:<14} {rule.title}")
    typer.echo(f"{len(rules)} checks")


@app.command()
def explain(
    rule_id: Annotated[str, typer.Argument(help="Check id, for example KAMPE-COMBO-001.")],
) -> None:
    """Explain one check in plain language."""
    rule = rule_by_id(rule_id)
    if rule is None:
        typer.echo(f"kampe: unknown check {rule_id}. Run `kampe rules list`.", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"{rule.id}  {rule.title}")
    typer.echo(f"Severity: {rule.severity.value}")
    typer.echo(f"Category: {rule.category}")
    typer.echo("")
    typer.echo(rule.summary)
    typer.echo("")
    typer.echo(f"Fix: {rule.fix}")
