![Kampe banner: a wireframe dragon coiled around a lock, beside the word Kampe](docs/assets/kampe-banner.png)

# Kampe

Ward the tools your agent can touch, and what they can do together.

[![CI](https://github.com/mathena-labs/kampe/actions/workflows/ci.yml/badge.svg)](https://github.com/mathena-labs/kampe/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![PyPI](https://img.shields.io/badge/PyPI-not%20published%20yet-lightgrey)](#install)

Kampe is part of the Phylakes, Mathena Labs' family of open-source AI security tools. It is a local scanner for the config files that tell an AI assistant which tools it may use.

**Defensive use only.** Run it on systems you own or are allowed to audit. Kampe reads files. It does not connect to servers, attack anything, or call an AI model.

## Why Kampe

Teams paste a JSON snippet into Claude Desktop, Cursor, VS Code, Windsurf, or a custom agent and turn on auto-approve. That one file can give a single assistant the inbox, the disk, a shell, and the open web at the same time.

MCP (Model Context Protocol) is the plug that connects an assistant to those tools. The risk is not a clever exploit against a server. The risk is the combination already written in the config:

- **Leaked secrets.** API tokens and private keys checked into `env` blocks, command arguments, URLs, or headers.
- **Over-broad permissions.** A shell with no allowlist, a filesystem rooted at `/` or your home directory, or a switch that skips human approval.
- **Prompt injection in tool descriptions.** Hidden characters or instructions buried in the text the assistant trusts as a tool's manual.
- **The lethal trifecta.** Private data, plus content an attacker can write (an email, a web page, a ticket), plus a way to send data out. One injected sentence can then walk the data out.
- **Supply chain and shadow servers.** An unpinned `npx` or `uvx` command that installs whatever is newest, an `http://` endpoint, or two servers exposing the same tool name so one can impersonate the other.

Kampe answers a question the live scanners do not: before the agent starts, does this config already have the keys, the inbox, and a way to send them out? Cisco mcp-scanner and Snyk Agent Scan are strong when you connect to a server and inspect tool descriptions. Kampe stays on disk. No account and no model key.

## What it checks

Each row is a rule. `kampe explain KAMPE-COMBO-001` prints the plain-language fix. The full pack, and how to add a rule, is in [docs/checks.md](docs/checks.md).

| ID | Severity | What it catches |
| --- | --- | --- |
| KAMPE-SECRET-001 | high | A hardcoded token or password in an environment variable or command argument |
| KAMPE-SECRET-002 | high | A secret in a server URL, query string, or header |
| KAMPE-SECRET-003 | high | A known key shape (`ghp_`, `sk-`, `sk-proj-`, `AKIA`, `xoxb-`, and others); the value is redacted |
| KAMPE-SECRET-004 | critical | A private key block in the config |
| KAMPE-PERM-001 | high | A shell or exec tool with no command allowlist |
| KAMPE-PERM-002 | high | A filesystem allowlist of `/`, `~`, a home directory, or a drive root |
| KAMPE-PERM-003 | high | SSH, AWS, Kubernetes, or gcloud credential directories in scope |
| KAMPE-PERM-004 | high | `autoApprove`, yolo, or another switch that skips approval |
| KAMPE-PERM-005 | medium | A fetch or browser tool with no host allowlist |
| KAMPE-PERM-006 | high | A payment or money-moving tool turned on |
| KAMPE-PERM-007 | medium | A database tool with no database name or role limit |
| KAMPE-INJ-001 | medium | A tool that reads untrusted email, web pages, issues, or chat |
| KAMPE-INJ-002 | medium | A tool description loaded from a remote URL |
| KAMPE-INJ-003 | high | Hidden Unicode or bidirectional characters in a name or description |
| KAMPE-INJ-004 | medium | Instruction-like language in a tool description |
| KAMPE-COMBO-001 | critical | Lethal trifecta: private data, untrusted input, and a way to send data out |
| KAMPE-COMBO-002 | critical | Credential or vault access together with any outbound channel |
| KAMPE-COMBO-003 | high | A shell together with untrusted input |
| KAMPE-COMBO-004 | high | Send-email or send-message together with untrusted input |
| KAMPE-COMBO-005 | critical | Money movement together with untrusted input |
| KAMPE-SUPPLY-001 | medium | `npx`, `uvx`, or `pip` with no version pin |
| KAMPE-SUPPLY-002 | medium | An MCP endpoint that uses `http://` instead of `https://` or stdio |
| KAMPE-SHADOW-001 | medium | The same tool name exposed by two servers |

Kampe infers capabilities from server names, package arguments, declared tool names, and filesystem paths. It does not ask a running server what tools it offers.

## Install

Kampe is not on PyPI yet. The package is ready to publish; until then, install from GitHub. You need Python 3.11 or newer.

With [pipx](https://pipx.pypa.io/) (leaves Kampe on your PATH):

```bash
pipx install "kampe @ git+https://github.com/mathena-labs/kampe.git"
```

One shot, without a permanent install, using [uv](https://docs.astral.sh/uv/):

```bash
uvx --from git+https://github.com/mathena-labs/kampe.git kampe scan
```

From a git checkout:

```bash
git clone https://github.com/mathena-labs/kampe.git
cd kampe
pip install .
```

Plain `pip` from GitHub, if you do not use pipx:

```bash
pip install "kampe @ git+https://github.com/mathena-labs/kampe.git"
```

## Quick start

Point Kampe at a file or a folder. With no path, it looks in the current directory and in the usual per-user config locations.

```bash
kampe scan
kampe scan ./my-agent
kampe scan examples/
kampe scan --config .mcp.json --fail-on high
kampe rules list
kampe explain KAMPE-COMBO-001
```

This repository includes a deliberately unsafe example and a clean one. The unsafe agent is named `research`. The token in it is a fake sequential string, not a live key. Scan the examples:

```bash
kampe scan examples/ --no-write
```

`--no-write` prints the report and does not save files. A normal scan also writes `kampe-report.md` and `kampe.sarif` in the current directory. You should see this, and the process should exit with code 2. That exit code means "findings at or above high", not "Kampe crashed".

```text
$ kampe scan examples/
Kampe 0.1.0    8 configs    13 tools    22 findings
Defensive use only. Read-only config audit; no network, secrets redacted.

CRITICAL  KAMPE-COMBO-001  lethal trifecta in agent "research"
           private data (gmail, fs); untrusted content (gmail, fetch); exfiltration (gmail, fetch,
           smtp, shell); autoApprove is true.
CRITICAL  KAMPE-COMBO-002  credentials plus outbound in agent "research"
           credentials (fs); exfiltration (gmail, fetch, smtp, shell); autoApprove is true.
HIGH      KAMPE-COMBO-003  shell plus untrusted input in agent "research"
           shell (shell); untrusted content (gmail, fetch); autoApprove is true.
HIGH      KAMPE-COMBO-004  send plus untrusted input in agent "research"
           send (gmail, smtp); untrusted content (gmail, fetch); autoApprove is true.
HIGH      KAMPE-INJ-003  hidden Unicode in tool fetch
           Code points: U+202E, U+200B. Characters are not echoed.
HIGH      KAMPE-PERM-001  unrestricted shell on server "shell"
           command: npx -y mcp-server-shell
HIGH      KAMPE-PERM-002  filesystem allowlist on "fs" includes "/"
           command: npx -y @modelcontextprotocol/server-filesystem --allowed-dir /
HIGH      KAMPE-PERM-003  credential directories in scope for "fs"
           command: npx -y @modelcontextprotocol/server-filesystem --allowed-dir /
HIGH      KAMPE-PERM-004  approval bypass on agent "research"
           autoApprove is true
HIGH      KAMPE-SECRET-002  secret in query parameter api_key (redacted)
           Credential location: query parameter api_key. The value is redacted.
HIGH      KAMPE-SECRET-003  GitHub personal access token in env GITHUB_TOKEN on server gmail (redacted)
           Known token shape at /mcpServers/gmail/env/GITHUB_TOKEN. The value is redacted.
MEDIUM    KAMPE-INJ-001  untrusted content via gmail, fetch
           Servers: gmail, fetch.
MEDIUM    KAMPE-INJ-002  remote tool description for remote_echo
           Remote description URL host: tools.example.com.
MEDIUM    KAMPE-INJ-004  instruction-like description on fetch
           Matched phrase: 'Ignore previous instructions'.
MEDIUM    KAMPE-PERM-005  unrestricted fetch on server "fetch"
           command: uvx mcp-server-fetch
MEDIUM    KAMPE-SHADOW-001  tool send_message is exposed by gmail, smtp
           Servers: gmail, smtp.
MEDIUM    KAMPE-SUPPLY-001  unpinned npx @acme/gmail-mcp
           command: npx -y @acme/gmail-mcp
MEDIUM    KAMPE-SUPPLY-001  unpinned npx @acme/mcp-server
           command: npx -y @acme/mcp-server
MEDIUM    KAMPE-SUPPLY-001  unpinned npx @modelcontextprotocol/server-filesystem
           command: npx -y @modelcontextprotocol/server-filesystem --allowed-dir /
MEDIUM    KAMPE-SUPPLY-001  unpinned npx mcp-server-shell
           command: npx -y mcp-server-shell
MEDIUM    KAMPE-SUPPLY-001  unpinned uvx mcp-server-fetch
           command: uvx mcp-server-fetch
MEDIUM    KAMPE-SUPPLY-002  http:// endpoint on "remote"
           url: http://mcp.example.com/mcp?api_key=***

exit 2  (--fail-on high)
```

The clean config is the opposite. This exits 0:

```bash
kampe scan examples/clean-mcp.json --no-write
```

`examples/formats/` holds the same kind of safe server written the way Claude Desktop, Cursor, VS Code, Windsurf, and Claude Code expect it. The shareable write-up of the bad agent is [examples/sample-report.md](examples/sample-report.md).

## Use in GitHub Actions

The Action in this repo runs the same `kampe scan` command. There is no release tag yet. After `main` contains this file, pin `@main` or, later, a commit SHA.

The scan exits 2 when it finds a high or critical issue. That fails the job on purpose. The SARIF upload still runs, so GitHub can show the findings under Security, then Code scanning alerts.

```yaml
name: Kampe
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  kampe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: mathena-labs/kampe@main
        with:
          path: .
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: kampe.sarif
```

`security-events: write` is what lets the SARIF file become code-scanning alerts. `if: always()` uploads the report even when the scan fails the gate. Code scanning must be enabled for the repository (Settings, then Code security). Set `sarif-file` to empty if you do not want the file.

## Output formats

| Format | Flag | What it is |
| --- | --- | --- |
| Terminal | `--format pretty` (the default) | A short list for a person at the keyboard |
| Markdown | `--format markdown` | A report you can paste into a pull request or an email |
| JSON | `--format json` | One object for scripts |
| SARIF | `--format sarif` | A standard file GitHub code scanning can import |

```bash
kampe scan examples/ --format json --out kampe.json --no-write
kampe scan examples/ --format markdown --out kampe-report.md --no-write
kampe scan examples/ --format sarif --out kampe.sarif --no-write
```

A secret never appears in any of these. The finding names the type, the location, a prefix such as `ghp_`, the length, and a short fingerprint.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No finding at or above the threshold |
| 2 | The gate failed. Kampe worked, and the config has a finding you asked it to fail on |
| 1 | Kampe could not run: missing path, unreadable file you named explicitly, or a bad flag |

The default threshold is `high`, so critical and high findings exit 2. Medium findings are printed and do not fail the gate unless you ask:

```bash
kampe scan examples/ --fail-on medium   # also fails on medium
kampe scan examples/ --fail-on none     # always exit 0 if Kampe itself ran
```

## Configuration and custom rules

Kampe has no settings file of its own in v0.1. You choose a path, a format, and a fail threshold with flags. It discovers configs by file name: `mcp.json`, `.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, Windsurf's `mcp_config.json`, Claude Code's `.claude/settings.json`, and similar. With no path, it also checks the usual files under your home directory when they exist. Comments in JSON (JSONC) and YAML with the same shape are accepted.

What it flags lives in [`rules/`](rules/), as YAML. A new token shape, phrase, package, or dangerous combination does not need a code change. For example, to flag a made-up token prefix, add a shape under `shapes` in `rules/secrets.yml`:

```yaml
- name: Example service token
  prefix: exm_
  regex: '(?<![A-Za-z0-9])exm_[A-Za-z0-9]{20,}'
```

Use a fake value in tests, never a live key. `kampe rules list` shows every id. `kampe explain RULE-ID` prints the summary and the fix. [docs/checks.md](docs/checks.md) lists the `detect` kinds the engine already understands. A brand-new kind of check needs a small code change and a test. See [CONTRIBUTING.md](CONTRIBUTING.md).

## FAQ

**Is it safe to run?**
Yes, on configs you are allowed to read. Kampe is defensive and read-only. It does not start the servers in the config, send payloads, or change files except the report you asked it to write.

**Does it send data anywhere?**
No. There is no network call, no account, and no AI model. Config text stays on the machine. Reports omit secret values.

**Why did it exit 2 on the examples?**
The examples include an intentionally unsafe agent. Exit 2 is the gate doing its job. `kampe scan examples/clean-mcp.json` exits 0.

**Will it print my API key?**
No. It reports the kind of key, where it was, and a fingerprint. Rotate a key that was ever committed, even though Kampe redacts it.

**Does it connect to MCP servers to list their tools?**
Not in v0.1. It only reads the config. A later version may add an explicit opt-in flag for live listing. It will stay off unless you ask.

## Roadmap

v0.1 is discovery, the checks above, redaction, terminal, Markdown, JSON, and SARIF output, and a GitHub Action.

Later, if they earn a place: an explicit flag for live tool listing, hashes of tool descriptions so a later change is visible, an allow and deny policy file, more agent frameworks, a local-model explanation mode, and a picture of the tool combination in the report. Live listing will stay opt-in. None of that is in this version.

## Contributing

Issues and pull requests are welcome, including a new YAML rule. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).

```bash
pip install -e ".[dev]"
ruff check kampe tests
pytest
```

## Security policy

Report a vulnerability in private. Use [GitHub security advisories](https://github.com/mathena-labs/kampe/security/advisories/new). Do not open a public issue that contains a live token. Details are in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
