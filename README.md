# Kampe

Ward the tools your agent can touch, and what they can do together.

Kampe is an offline scanner for MCP server configs and AI-agent tool manifests. One JSON file can give a single agent the inbox, the filesystem, a shell, and the public web at the same time. A prompt injection in a page, an email, or a ticket can then use those tools against the person who approved them. That combination is the lethal trifecta: private data, untrusted input, and an outbound channel.

Most MCP scanners look for poisoned tool descriptions. Kampe tells you whether the agent already has the keys, the inbox, and a way to send them out. It reads config files on disk. It does not connect to servers, send payloads, or call a model.

**Defensive use only.** Run Kampe on systems you own or are allowed to audit. It is a read-only warden, not an exploit tool.

## Quick start

Kampe is not published to PyPI. Install it from this repository:

```bash
pipx install "kampe @ git+https://github.com/mathena-labs/kampe.git"
# or, without a permanent install:
uvx --from git+https://github.com/mathena-labs/kampe.git kampe scan
```

From a checkout:

```bash
pip install .
kampe scan
```

`kampe scan` with no path reads the current directory and known user config locations (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Continue, and a generic `mcp.json`). Pass a file or directory to limit the scan. A default run prints a terminal report and writes `kampe-report.md` and `kampe.sarif` in the working directory.

```bash
kampe scan
kampe scan ./my-agent
kampe scan examples/
kampe scan --config .mcp.json --fail-on high
kampe scan examples/vulnerable-mcp.json --format sarif --out kampe.sarif --no-write
kampe rules list
kampe explain KAMPE-COMBO-001
```

Exit codes: `0` means nothing at or above the threshold, `2` means the gate failed, `1` means Kampe itself could not run. The default threshold is `high`. Use `--fail-on none` to print findings without failing.

## Example

`examples/vulnerable-mcp.json` is a deliberately bad agent named `research`: Gmail, an open fetch tool, SMTP, a filesystem rooted at `/`, a shell, `autoApprove`, an unpinned `npx`/`uvx` command, an `http://` endpoint, and a fake GitHub token. The token is a sequential stand-in (`ghp_` plus `0-9a-z`). It is not a live credential. `examples/clean-mcp.json` is a pinned filesystem server scoped to `/work/notes` and produces no findings.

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

The clean configs under `examples/formats/` are there so discovery can show Claude Desktop, Cursor, VS Code, Windsurf, Claude Code, and a generic `.mcp.json`. They add servers and tools, not findings. The shareable write-up for the bad agent is [`examples/sample-report.md`](examples/sample-report.md). A secret finding reports the type, the location, the prefix, the length, and a short fingerprint. It never prints the value.

## Checks

v0.1 is a deterministic pack in [`rules/`](rules/). New token shapes, package patterns, and capability combinations can land as YAML. See [`docs/checks.md`](docs/checks.md) for what each check looks at.

| ID | Severity | What it catches |
| --- | --- | --- |
| KAMPE-SECRET-001 | high | Hardcoded API keys or tokens in env blocks |
| KAMPE-SECRET-002 | high | Secrets in server URLs, query strings, or headers |
| KAMPE-SECRET-003 | high | Known token shapes such as `ghp_`, `sk-`, `AKIA`, `xoxb-`; value redacted |
| KAMPE-SECRET-004 | critical | Private key material in a config file |
| KAMPE-PERM-001 | high | Unrestricted shell or exec tools |
| KAMPE-PERM-002 | high | Filesystem allowlists that include `/`, `~`, a home directory, or a drive root |
| KAMPE-PERM-003 | high | SSH, AWS, kube, or gcloud directories in scope |
| KAMPE-PERM-004 | high | `autoApprove`, yolo, or approval-bypass flags |
| KAMPE-PERM-005 | medium | Fetch or browse tools with no host allowlist |
| KAMPE-PERM-006 | high | Payment or money-move tools enabled |
| KAMPE-PERM-007 | medium | Database tools with no database or role allowlist |
| KAMPE-INJ-001 | medium | Tools that ingest untrusted email, web, issues, or chat |
| KAMPE-INJ-002 | medium | Tool descriptions loaded from a remote URL |
| KAMPE-INJ-003 | high | Hidden Unicode or bidirectional overrides in names or descriptions |
| KAMPE-INJ-004 | medium | Instruction-like language in a tool description |
| KAMPE-COMBO-001 | critical | Lethal trifecta: private data, untrusted input, and an outbound channel |
| KAMPE-COMBO-002 | critical | Credential or vault access plus any outbound channel |
| KAMPE-COMBO-003 | high | Shell plus untrusted input |
| KAMPE-COMBO-004 | high | Send-email or send-message plus untrusted input |
| KAMPE-COMBO-005 | critical | Money movement plus untrusted input |
| KAMPE-SUPPLY-001 | medium | `npx`, `uvx`, or `pip` with no version pin |
| KAMPE-SUPPLY-002 | medium | `http://` MCP endpoints |
| KAMPE-SHADOW-001 | medium | The same tool name exposed by two servers |

Capabilities are inferred from server names, package arguments, declared tool names, and filesystem scope. Kampe does not ask a server what tools it offers.

## GitHub Action

There is no release tag yet. Point the action at `main`, or at a commit, until you pin one.

```yaml
name: Kampe
on: [pull_request]
permissions:
  contents: read
jobs:
  kampe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mathena-labs/kampe@main
        with:
          path: .
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: kampe.sarif
```

The action installs this repo and runs the same `kampe scan` command. It writes `kampe.sarif` unless you set `sarif-file` empty.

## What it reads

Project files, searched a few directories deep, skipping `node_modules`, virtualenvs, and VCS metadata:

- `mcp.json`, `.mcp.json`, `mcp_config.json`, and names ending in `mcp.json`
- `claude_desktop_config.json`, `cline_mcp_settings.json`
- `.cursor/mcp.json`, `.vscode/mcp.json`
- `.windsurf/mcp.json`, `.windsurf/mcp_config.json`
- `.claude/settings.json`, `.claude/settings.local.json`, `.claude/mcp.json`
- `.continue/mcp.json`

With no path argument, Kampe also checks per-user files when they exist: Claude Desktop, Claude Code (`~/.claude.json`), Cursor, VS Code, and Windsurf. JSONC comments and trailing commas are accepted, and so is YAML with the same shape. VS Code's `servers` key and Zed's `context_servers` key are recognized.

## How this compares

Cisco [mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) and [Snyk Agent Scan](https://github.com/snyk/agent-scan) (formerly Invariant MCP-Scan) are the tools people already use for tool poisoning, tool shadowing, and, in Snyk's case, rug-pull hashes of tool descriptions. They can connect to a server and inspect the live tool list. That is a different job.

| | Kampe | Cisco mcp-scanner | Snyk Agent Scan |
| --- | --- | --- | --- |
| Question it answers | What is this agent allowed to do, in combination? | Are these tool descriptions poisoned? | Are tool descriptions poisoned, shadowed, or changed? |
| Input | Local config files | Often a live MCP server | Often a live MCP server |
| Network | None | Can connect | Can connect |
| Account or model key | None | Optional analyzers may need one | Some features need an account |
| Secrets in the config | Redacted findings | Not the focus | Not the focus |
| Output | Terminal, Markdown, JSON, SARIF | Reports | Reports |

Use a live scanner when you need the tool list the server actually returns. Run Kampe first, on the config, before the agent starts.

## Roadmap

v0.1 is config discovery, the checks above, redaction, terminal, Markdown, JSON, and SARIF output, and a GitHub Action. No model and no live server calls.

Later, if they earn a place: an explicit flag for live tool listing, description hashes for rug pulls, an allow/deny policy file, more agent frameworks (LangGraph, CrewAI, OpenAI Agents SDK), a local-model explanation mode, and a combination graph in the report. Those are not in this version. Live listing will stay opt-in.

## Development

```bash
pip install -e ".[dev]"
ruff check kampe tests
pytest
kampe scan examples --no-write
```

The last command exits 2. That is the gate failing on the demo, not a broken install. See [CONTRIBUTING.md](CONTRIBUTING.md) to add a check, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

Apache-2.0. See [LICENSE](LICENSE).
