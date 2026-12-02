"""Run the YAML rule pack against one parsed config."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from kampe.checks.analyze import (
    analyze,
    database_is_scoped,
    has_constraint,
    is_broad_path,
    sensitive_paths,
)
from kampe.models import Finding, Location, Severity
from kampe.parse.model import ParsedConfig, ServerSpec
from kampe.redact import (
    Vault,
    fingerprint,
    is_placeholder,
    looks_like_path_or_reference,
    redact_url,
    sensitive_header,
    sensitive_query,
)
from kampe.rules import Catalog, Rule, token_regexes

_HIDDEN = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_HIDDEN.update({0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF, 0x2060, 0x180E, 0xE0001})
_HIDDEN.update(range(0xE0020, 0xE007F))

_RUNNERS = {"npx", "npm", "pnpm", "yarn", "uvx", "pip", "pipx"}
_VALUE_FLAGS = {
    "--allowed-dir",
    "--allowed-directory",
    "--allow-dir",
    "--allow-host",
    "--allowed-host",
    "--allowed-hosts",
    "--allowlist",
    "--allow-url",
    "--allowed-urls",
    "--root",
    "--database",
    "--dbname",
    "--db",
    "--schema",
    "--role",
    "--port",
    "--host",
    "--directory",
    "--config",
    "--prefix",
    "--package",
    "-p",
    "--cwd",
    "--path",
    "-c",
}


def run_checks(
    config: ParsedConfig, rules: tuple[Rule, ...], catalog: Catalog, vault: Vault
) -> list[Finding]:
    analyze(config, catalog)
    findings: list[Finding] = []
    by_id = {rule.id: rule for rule in rules}
    findings.extend(_secrets(config, rules, vault))
    findings.extend(_permissions(config, rules))
    findings.extend(_injection(config, rules))
    findings.extend(_supply(config, rules, vault))
    findings.extend(_combos(config, [rule for rule in rules if rule.detect == "capability_combo"]))
    ordered = sorted(
        findings, key=lambda item: (item.id, item.location.pointer or "", item.headline)
    )
    unique: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in ordered:
        key = (finding.id, finding.location.pointer or "", finding.headline)
        if key in seen or finding.id not in by_id:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _secrets(config: ParsedConfig, rules: tuple[Rule, ...], vault: Vault) -> list[Finding]:
    shape_rule = _one(rules, "KAMPE-SECRET-003")
    pem_rule = _one(rules, "KAMPE-SECRET-004")
    env_rule = _one(rules, "KAMPE-SECRET-001")
    url_rule = _one(rules, "KAMPE-SECRET-002")
    shapes = _shapes(shape_rule)
    pem = re.compile(str(pem_rule.param("regex")))
    name_re = re.compile(str(env_rule.param("name_regex")))
    findings: list[Finding] = []
    for parts, value in _walk_strings(config.raw):
        if not value:
            continue
        pointer = _pointer(parts)
        if pem.search(value):
            vault.add(value)
            findings.append(
                _finding(
                    pem_rule,
                    config,
                    headline="private key material in config (redacted)",
                    message=(
                        f"{_place(parts)} contains private key material "
                        f"({len(value)} characters, fingerprint {fingerprint(value)})."
                    ),
                    evidence=[f"Matched a private-key header at {pointer}. The key is redacted."],
                    pointer=pointer,
                    fp=fingerprint(value),
                )
            )
            continue
        match = _first_shape(value, shapes)
        if match is not None:
            name, prefix, token = match
            vault.add(token)
            vault.add(value)
            article = "an" if name[:1].lower() in "aeiou" else "a"
            findings.append(
                _finding(
                    shape_rule,
                    config,
                    headline=f"{name} in {_place(parts)} (redacted)",
                    message=(
                        f"{_place(parts)} looks like {article} {name} "
                        f"(prefix {prefix}, {len(token)} characters, fingerprint {fingerprint(token)})."
                    ),
                    evidence=[f"Known token shape at {pointer}. The value is redacted."],
                    pointer=pointer,
                    fp=fingerprint(token),
                )
            )
            continue
        url_findings = _url_secrets(url_rule, config, parts, value, vault)
        if url_findings:
            findings.extend(url_findings)
            continue
        if (
            _is_env(parts)
            and name_re.search(parts[-1])
            and not is_placeholder(value)
            and not looks_like_path_or_reference(value)
        ):
            if value.strip().isdigit():
                continue
            vault.add(value)
            findings.append(
                _finding(
                    env_rule,
                    config,
                    headline=f"hardcoded {_place(parts)} (redacted)",
                    message=(
                        f"{_place(parts)} is a hardcoded secret "
                        f"({len(value)} characters, fingerprint {fingerprint(value)})."
                    ),
                    evidence=[
                        f"Variable name matches a secret pattern at {pointer}. The value is redacted."
                    ],
                    pointer=pointer,
                    fp=fingerprint(value),
                )
            )
    findings.extend(_arg_secrets(config, env_rule, name_re, vault, findings))
    return findings


def _arg_secrets(
    config: ParsedConfig,
    rule: Rule,
    name_re: re.Pattern[str],
    vault: Vault,
    existing: list[Finding],
) -> list[Finding]:
    """Secrets passed as command-line flags, such as `--api-key VALUE` or `--token=VALUE`."""
    found: list[Finding] = []
    for server in config.servers:
        args = server.args
        for index, arg in enumerate(args):
            if not arg.startswith("-"):
                continue
            flag, inline = _flag_and_value(arg)
            if not _named_secret_flag(flag, name_re):
                continue
            value = inline
            value_index = index
            if value is None and index + 1 < len(args) and not args[index + 1].startswith("-"):
                value = args[index + 1]
                value_index = index + 1
            if (
                not value
                or is_placeholder(value)
                or looks_like_path_or_reference(value)
                or value.strip().isdigit()
            ):
                continue
            vault.add(value)
            pointer = _join_pointer(server.pointer, "args", str(index))
            covered = {pointer, _join_pointer(server.pointer, "args", str(value_index))}
            # A known token shape on this same argument already covers the value.
            if _secret_already_at(existing, covered):
                continue
            found.append(
                _finding(
                    rule,
                    config,
                    headline=f"hardcoded argument {flag} on server {server.name} (redacted)",
                    message=(
                        f"Argument {flag} on server {server.name} is a hardcoded secret "
                        f"({len(value)} characters, fingerprint {fingerprint(value)})."
                    ),
                    evidence=[
                        f"Flag name matches a secret pattern at {pointer}. The value is redacted."
                    ],
                    pointer=pointer,
                    fp=fingerprint(value),
                )
            )
    return found


def _flag_and_value(arg: str) -> tuple[str, str | None]:
    flag, inline = _split_flag(arg)
    if inline is None and "=" in arg:
        flag, inline = arg.split("=", 1)
        flag = flag.lower()
    return flag, inline


def _named_secret_flag(flag: str, name_re: re.Pattern[str]) -> bool:
    name = flag.lstrip("-").replace("-", "_")
    return bool(name and name_re.search(name))


def _takes_secret_value(
    token: str, flag: str, inline: str | None, secret_names: re.Pattern[str]
) -> bool:
    if not token.startswith("-") or inline is not None or "=" in token:
        return False
    return _named_secret_flag(flag, secret_names)


def _secret_already_at(findings: list[Finding], pointers: set[str]) -> bool:
    return any(
        item.id.startswith("KAMPE-SECRET") and (item.location.pointer or "") in pointers
        for item in findings
    )


def _join_pointer(parent: str, *parts: str) -> str:
    base = parent.rstrip("/")
    tail = "/".join(parts)
    return f"{base}/{tail}" if base else f"/{tail}"


def _url_secrets(
    rule: Rule, config: ParsedConfig, parts: list[str], value: str, vault: Vault
) -> list[Finding]:
    findings: list[Finding] = []
    candidates: list[tuple[str, str]] = []
    if _is_url_field(parts) or "://" in value:
        candidates.append(("URL", value))
    if _is_header(parts) and sensitive_header(parts[-1]):
        candidates.append((f"header {parts[-1]}", value))
    for label, candidate in candidates:
        try:
            split = urlsplit(candidate)
        except ValueError:
            continue
        if split.password and not is_placeholder(split.password):
            vault.add(split.password)
            findings.append(_url_finding(rule, config, parts, f"{label} userinfo", split.password))
        for key, item in parse_qsl(split.query, keep_blank_values=True):
            if sensitive_query(key) and not is_placeholder(item):
                vault.add(item)
                findings.append(_url_finding(rule, config, parts, f"query parameter {key}", item))
        if (
            label.startswith("header")
            and not findings
            and not is_placeholder(candidate)
            and "${" not in candidate
            and not re.search(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", candidate)
        ):
            vault.add(candidate)
            findings.append(_url_finding(rule, config, parts, label, candidate))
    return findings


def _url_finding(
    rule: Rule, config: ParsedConfig, parts: list[str], where: str, secret: str
) -> Finding:
    return _finding(
        rule,
        config,
        headline=f"secret in {where} (redacted)",
        message=(
            f"{_place(parts)} has a credential in {where} "
            f"({len(secret)} characters, fingerprint {fingerprint(secret)})."
        ),
        evidence=[f"Credential location: {where}. The value is redacted."],
        pointer=_pointer(parts),
        fp=fingerprint(secret),
    )


def _permissions(config: ParsedConfig, rules: tuple[Rule, ...]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        if rule.id == "KAMPE-PERM-001":
            findings.extend(_capability_gap(config, rule))
        elif rule.id == "KAMPE-PERM-002":
            findings.extend(_path_roots(config, rule))
        elif rule.id == "KAMPE-PERM-003":
            findings.extend(_sensitive(config, rule))
        elif rule.id == "KAMPE-PERM-004":
            finding = _approval(config, rule)
            if finding:
                findings.append(finding)
        elif rule.id == "KAMPE-PERM-005":
            findings.extend(_capability_gap(config, rule))
        elif rule.id == "KAMPE-PERM-006":
            findings.extend(_capability_present(config, rule))
        elif rule.id == "KAMPE-PERM-007":
            findings.extend(_databases(config, rule))
    return findings


def _capability_gap(config: ParsedConfig, rule: Rule) -> list[Finding]:
    capability = str(rule.param("capability"))
    flags = [str(item) for item in (rule.param("allow_args") or [])]
    keys = [str(item) for item in (rule.param("allow_keys") or [])]
    findings: list[Finding] = []
    for server in config.servers:
        if capability not in server.capabilities:
            continue
        if flags or keys:
            if has_constraint(server, flags, keys):
                continue
        headline = f'unrestricted {capability} on server "{server.name}"'
        findings.append(
            _finding(
                rule,
                config,
                headline=headline,
                message=f'Server "{server.name}" has {capability} and no allowlist. {rule.summary}',
                evidence=[_command_evidence(server)],
                pointer=server.pointer,
            )
        )
    return findings


def _capability_present(config: ParsedConfig, rule: Rule) -> list[Finding]:
    capability = str(rule.param("capability"))
    findings: list[Finding] = []
    for server in config.servers:
        if capability not in server.capabilities:
            continue
        findings.append(
            _finding(
                rule,
                config,
                headline=f'{capability} tool on server "{server.name}"',
                message=f'Server "{server.name}" enables {capability}. {rule.summary}',
                evidence=[_command_evidence(server)],
                pointer=server.pointer,
            )
        )
    return findings


def _path_roots(config: ParsedConfig, rule: Rule) -> list[Finding]:
    findings: list[Finding] = []
    for server in config.servers:
        broad = [path for path in server.scope_paths if is_broad_path(path)]
        if not broad:
            continue
        shown = ", ".join(f'"{path}"' for path in broad)
        findings.append(
            _finding(
                rule,
                config,
                headline=f'filesystem allowlist on "{server.name}" includes {shown}',
                message=(
                    f'Server "{server.name}" is started with a filesystem scope of {shown}. '
                    "That includes the user home, SSH keys, and cloud credentials."
                ),
                evidence=[_command_evidence(server)],
                pointer=server.pointer,
            )
        )
    return findings


def _sensitive(config: ParsedConfig, rule: Rule) -> list[Finding]:
    findings: list[Finding] = []
    for server in config.servers:
        hits = sensitive_paths(server.scope_paths)
        if not hits:
            continue
        # A root-scope finding already explains that credential dirs are inside "/".
        # Still report this check: it is the explicit credential-directory result.
        findings.append(
            _finding(
                rule,
                config,
                headline=f'credential directories in scope for "{server.name}"',
                message=(
                    f'Server "{server.name}" can read {", ".join(hits)} '
                    f"through scope {', '.join(server.scope_paths)}."
                ),
                evidence=[_command_evidence(server)],
                pointer=server.pointer,
            )
        )
    return findings


def _approval(config: ParsedConfig, rule: Rule) -> Finding | None:
    if not config.approval_evidence:
        return None
    detail = "; ".join(config.approval_evidence)
    return _finding(
        rule,
        config,
        headline=f'approval bypass on agent "{config.agent}"',
        message=f'Agent "{config.agent}" skips tool approval. {detail}.',
        evidence=config.approval_evidence,
        pointer="",
    )


def _databases(config: ParsedConfig, rule: Rule) -> list[Finding]:
    findings: list[Finding] = []
    for server in config.servers:
        if "database" not in server.capabilities:
            continue
        if database_is_scoped(server):
            continue
        findings.append(
            _finding(
                rule,
                config,
                headline=f'database tool "{server.name}" has no database allowlist',
                message=f'Server "{server.name}" can reach a database without a database name or role allowlist.',
                evidence=[_command_evidence(server)],
                pointer=server.pointer,
            )
        )
    return findings


def _injection(config: ParsedConfig, rules: tuple[Rule, ...]) -> list[Finding]:
    findings: list[Finding] = []
    untrusted = _one(rules, "KAMPE-INJ-001")
    remote = _one(rules, "KAMPE-INJ-002")
    hidden = _one(rules, "KAMPE-INJ-003")
    instruction = _one(rules, "KAMPE-INJ-004")
    shadow = _one(rules, "KAMPE-SHADOW-001")
    exposed = [server.name for server in config.servers if "untrusted_input" in server.capabilities]
    if exposed:
        names = ", ".join(exposed)
        findings.append(
            _finding(
                untrusted,
                config,
                headline=f"untrusted content via {names}",
                message=(
                    f'Agent "{config.agent}" ingests untrusted content through {names}. '
                    "Email, web pages, issues, and chat can carry injected instructions."
                ),
                evidence=[f"Servers: {names}."],
                pointer="",
            )
        )
    patterns = [re.compile(str(item)) for item in (instruction.param("patterns") or [])]
    for server in config.servers:
        for tool in server.tools:
            url = tool.description_url
            if url is None and re.fullmatch(r"https?://\S+", tool.description.strip()):
                url = tool.description.strip()
            if url:
                findings.append(
                    _finding(
                        remote,
                        config,
                        headline=f"remote tool description for {tool.name}",
                        message=(
                            f'Tool "{tool.name}" on server "{server.name}" loads its description from '
                            f"{redact_url(url)}."
                        ),
                        evidence=[f"Remote description URL host: {_host(url)}."],
                        pointer=server.pointer,
                    )
                )
            blob = f"{tool.name}\n{tool.description}"
            hidden_points = _hidden_points(blob)
            if hidden_points:
                findings.append(
                    _finding(
                        hidden,
                        config,
                        headline=f"hidden Unicode in tool {tool.name}",
                        message=(
                            f'Tool "{_visible(tool.name)}" on server "{server.name}" contains hidden characters: '
                            f"{', '.join(hidden_points)}."
                        ),
                        evidence=[
                            f"Code points: {', '.join(hidden_points)}. Characters are not echoed."
                        ],
                        pointer=server.pointer,
                    )
                )
            cleaned = _strip_hidden(tool.description)
            for pattern in patterns:
                matched = pattern.search(cleaned)
                if not matched:
                    continue
                phrase = matched.group(0)
                findings.append(
                    _finding(
                        instruction,
                        config,
                        headline=f"instruction-like description on {tool.name}",
                        message=(
                            f'Tool "{_visible(tool.name)}" on server "{server.name}" '
                            f"uses instruction-like language ({phrase!r})."
                        ),
                        evidence=[f"Matched phrase: {phrase!r}."],
                        pointer=server.pointer,
                    )
                )
                break
        server_hidden = _hidden_points(server.name)
        if server_hidden:
            findings.append(
                _finding(
                    hidden,
                    config,
                    headline=f"hidden Unicode in server name {_visible(server.name) or server.pointer}",
                    message=f"Server name contains hidden characters: {', '.join(server_hidden)}.",
                    evidence=[f"Code points: {', '.join(server_hidden)}."],
                    pointer=server.pointer,
                )
            )
    grouped: dict[str, list[str]] = {}
    for server in config.servers:
        for tool in server.tools:
            grouped.setdefault(tool.name.casefold(), []).append(server.name)
    for tool_name, servers in grouped.items():
        distinct = list(dict.fromkeys(servers))
        if len(distinct) < 2:
            continue
        findings.append(
            _finding(
                shadow,
                config,
                headline=f"tool {tool_name} is exposed by {', '.join(distinct)}",
                message=(
                    f'Tool "{tool_name}" is exposed by servers {", ".join(distinct)}. '
                    "One description can shadow the other."
                ),
                evidence=[f"Servers: {', '.join(distinct)}."],
                pointer="",
            )
        )
    return findings


def _supply(config: ParsedConfig, rules: tuple[Rule, ...], vault: Vault) -> list[Finding]:
    findings: list[Finding] = []
    unpinned = _one(rules, "KAMPE-SUPPLY-001")
    insecure = _one(rules, "KAMPE-SUPPLY-002")
    secret_names = re.compile(str(_one(rules, "KAMPE-SECRET-001").param("name_regex")))
    for server in config.servers:
        runner, packages, yes_flag = _packages(server, secret_names)
        loose = [spec for spec in packages if not _is_pinned(spec)]
        if runner and loose:
            shown = " ".join(_safe_token(part) for part in [server.command or "", *server.args] if part)
            if yes_flag:
                note = " It passes a yes-flag, so the runner will not ask before installing."
            elif runner in {"uvx", "pip", "pipx"}:
                note = " This runner executes the latest package without a prompt."
            else:
                note = ""
            findings.append(
                _finding(
                    unpinned,
                    config,
                    headline=f"unpinned {runner} {' '.join(loose)}",
                    message=f'Server "{server.name}" runs `{shown}` and does not pin a version.{note}',
                    evidence=[f"command: {shown}"],
                    pointer=server.pointer,
                )
            )
        urls = [server.url] if server.url else []
        urls.extend(arg for arg in server.args if arg.startswith("http://"))
        for url in urls:
            if not url.lower().startswith("http://"):
                continue
            vault.add(url)
            safe = redact_url(url)
            findings.append(
                _finding(
                    insecure,
                    config,
                    headline=f'http:// endpoint on "{server.name}"',
                    message=f'Server "{server.name}" uses an unencrypted MCP endpoint ({safe}).',
                    evidence=[f"url: {safe}"],
                    pointer=server.pointer,
                )
            )
    return findings


def _combos(config: ParsedConfig, rules: list[Rule]) -> list[Finding]:
    findings: list[Finding] = []
    approval = (
        "; ".join(config.approval_evidence)
        if config.approval_evidence
        else "no approval bypass is set"
    )
    for rule in rules:
        required = [str(item) for item in (rule.param("requires") or [])]
        labels = rule.param("leg_labels") or {}
        if not isinstance(labels, dict):
            labels = {}
        if not required or any(
            not any(cap in server.capabilities for server in config.servers) for cap in required
        ):
            continue
        legs: list[str] = []
        for cap in required:
            names = [server.name for server in config.servers if cap in server.capabilities]
            label = str(labels.get(cap, cap))
            legs.append(f"{label} ({', '.join(names)})")
        opening = str(rule.param("opening") or rule.summary).format(agent=config.agent)
        headline = str(rule.param("headline") or rule.title).format(agent=config.agent)
        detail = "; ".join(legs) + f"; {approval}."
        findings.append(
            _finding(
                rule,
                config,
                headline=headline,
                message=opening,
                evidence=[detail],
                pointer="",
            )
        )
    return findings


def _packages(
    server: ServerSpec, secret_names: re.Pattern[str]
) -> tuple[str | None, list[str], bool]:
    if not server.command:
        return None, [], False
    base = _command_base(server.command)
    tokens = list(server.args)
    if base == "python":
        if len(tokens) >= 2 and tokens[0] == "-m" and tokens[1] in {"pip", "pipx"}:
            base = tokens[1]
            tokens = tokens[2:]
        else:
            return None, [], False
    if base not in _RUNNERS:
        return None, [], False
    if tokens and tokens[0] in {"exec", "dlx", "install"}:
        tokens = tokens[1:]
    yes = False
    packages: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        flag, inline = _split_flag(token)
        if flag in {"-y", "--yes"}:
            yes = True
            index += 1
            continue
        if flag in _VALUE_FLAGS and inline is None:
            index += 2
            continue
        if _takes_secret_value(token, flag, inline, secret_names):
            index += 2
            continue
        if token.startswith("-"):
            index += 1
            continue
        if _looks_like_path_token(token):
            index += 1
            continue
        packages.append(token)
        index += 1
    return base, packages, yes


def _split_flag(arg: str) -> tuple[str, str | None]:
    if arg.startswith("--") and "=" in arg:
        flag, value = arg.split("=", 1)
        return flag.lower(), value
    return arg.lower(), None


def _is_pinned(spec: str) -> bool:
    if "==" in spec:
        version = spec.split("==", 1)[1]
        return bool(version) and version not in {"latest", "*", "next"}
    name = spec
    if name.startswith("@") and "/" in name:
        name = name.split("/", 1)[1]
    if "@" not in name:
        return False
    version = name.split("@", 1)[1]
    if version in {"latest", "*", "next", ""}:
        return False
    return version[:1].isdigit()


def _looks_like_path_token(token: str) -> bool:
    if "://" in token:
        return True
    if token.startswith(("/", "~", "./", "../")):
        return True
    return bool(re.match(r"^[A-Za-z]:[\\/]", token))


def _command_base(command: str) -> str:
    name = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name.startswith("python"):
        return "python"
    return name


def _shapes(rule: Rule) -> list[tuple[str, str, re.Pattern[str]]]:
    shapes = rule.param("shapes") or []
    compiled: list[tuple[str, str, re.Pattern[str]]] = []
    if not isinstance(shapes, list):
        return compiled
    for shape in shapes:
        if not isinstance(shape, dict):
            continue
        compiled.append(
            (str(shape["name"]), str(shape.get("prefix") or ""), re.compile(str(shape["regex"])))
        )
    return compiled


def _first_shape(
    value: str, shapes: list[tuple[str, str, re.Pattern[str]]]
) -> tuple[str, str, str] | None:
    for name, prefix, regex in shapes:
        matched = regex.search(value)
        if matched:
            return name, prefix, matched.group(0)
    return None


def _walk_strings(value: object, parts: list[str] | None = None):
    parts = parts or []
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _walk_strings(item, [*parts, str(key)])
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_strings(item, [*parts, str(index)])
    elif isinstance(value, str):
        yield parts, value


def _pointer(parts: list[str]) -> str:
    if not parts:
        return ""
    escaped = [part.replace("~", "~0").replace("/", "~1") for part in parts]
    return "/" + "/".join(escaped)


def _place(parts: list[str]) -> str:
    if len(parts) >= 2 and parts[-2] in {"env", "environment"}:
        server = parts[-3] if len(parts) >= 3 else "config"
        return f"env {parts[-1]} on server {server}"
    if "headers" in parts:
        server = _server_from_parts(parts)
        return f"header {parts[-1]} on server {server}"
    if parts and parts[-1] in {"url", "serverUrl", "baseUrl"}:
        return f"URL on server {_server_from_parts(parts)}"
    if len(parts) >= 2 and parts[-2] in {"args", "arguments"}:
        return f"argument {parts[-1]} on server {_server_from_parts(parts)}"
    if parts:
        return parts[-1]
    return "value"


def _server_from_parts(parts: list[str]) -> str:
    for key in ("mcpServers", "servers", "context_servers"):
        if key in parts:
            index = parts.index(key)
            if index + 1 < len(parts):
                return parts[index + 1]
    return "config"


def _is_env(parts: list[str]) -> bool:
    return len(parts) >= 2 and parts[-2] in {"env", "environment"}


def _is_header(parts: list[str]) -> bool:
    return "headers" in parts or "httpHeaders" in parts


def _is_url_field(parts: list[str]) -> bool:
    return bool(parts) and parts[-1] in {"url", "serverUrl", "baseUrl"}


def _hidden_points(text: str) -> list[str]:
    points: list[str] = []
    for char in text:
        if ord(char) in _HIDDEN and f"U+{ord(char):04X}" not in points:
            points.append(f"U+{ord(char):04X}")
    return points


def _strip_hidden(text: str) -> str:
    return "".join(char for char in text if ord(char) not in _HIDDEN)


def _visible(text: str) -> str:
    cleaned = []
    for char in text:
        if ord(char) in _HIDDEN or not char.isprintable():
            continue
        cleaned.append(char)
    return "".join(cleaned).strip()


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or redact_url(url)
    except ValueError:
        return "redacted"


def _command_evidence(server: ServerSpec) -> str:
    if server.command:
        rendered = " ".join(_safe_token(part) for part in [server.command, *server.args])
        return f"command: {rendered}"
    if server.url:
        return f"url: {redact_url(server.url, token_regexes())}"
    return f"server: {server.name}"


def _safe_token(token: str) -> str:
    if "://" in token:
        return redact_url(token, token_regexes())
    for regex in token_regexes():
        if regex.search(token):
            return "***"
    return token


def _finding(
    rule: Rule,
    config: ParsedConfig,
    *,
    headline: str,
    message: str,
    evidence: list[str],
    pointer: str,
    fp: str | None = None,
) -> Finding:
    return Finding(
        id=rule.id,
        title=rule.title,
        headline=headline,
        severity=rule.severity if isinstance(rule.severity, Severity) else Severity(rule.severity),
        category=rule.category,
        message=message,
        evidence=evidence,
        fix=rule.fix,
        location=Location(
            path=config.path, pointer=pointer or None, line=_line_of(config.source_text, pointer)
        ),
        agent=config.agent,
        fingerprint=fp,
    )


def _line_of(source: str, pointer: str) -> int | None:
    if not pointer:
        return None
    token = pointer.rstrip("/").split("/")[-1].replace("~1", "/").replace("~0", "~")
    if token.isdigit():
        return None
    needle = f'"{token}"'
    for number, line in enumerate(source.splitlines(), start=1):
        if needle in line:
            return number
    return None


def _one(rules: tuple[Rule, ...], rule_id: str) -> Rule:
    for rule in rules:
        if rule.id == rule_id:
            return rule
    raise KeyError(rule_id)
