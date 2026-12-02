# Kampe report

Target: examples/vulnerable-mcp.json
Configs: examples/vulnerable-mcp.json
Findings: 2 critical, 9 high, 11 medium

Kampe is a defensive, read-only audit. It does not connect to MCP servers. Secret values are redacted; a finding reports the type, location, and fingerprint only.

## CRITICAL  KAMPE-COMBO-001  Lethal trifecta

The agent "research" can read private data, ingest untrusted content, and send data out. An injected instruction in a message or a web page could exfiltrate that data.

Evidence: private data (gmail, fs); untrusted content (gmail, fetch); exfiltration (gmail, fetch, smtp, shell); autoApprove is true.

Fix: Split these tools across agents, require approval on send, and allowlist fetch hosts.

Location: `examples/vulnerable-mcp.json`

## CRITICAL  KAMPE-COMBO-002  Credentials plus an outbound channel

The agent "research" can read credentials or a vault and also send data outside the machine.

Evidence: credentials (fs); exfiltration (gmail, fetch, smtp, shell); autoApprove is true.

Fix: Remove credential directories and vault tools from this agent. Put outbound tools in a separate agent that cannot read keys.

Location: `examples/vulnerable-mcp.json`

## HIGH  KAMPE-COMBO-003  Shell plus untrusted input

The agent "research" can run a shell and also reads untrusted content. An injected instruction can become a command.

Evidence: shell (shell); untrusted content (gmail, fetch); autoApprove is true.

Fix: Drop the shell, or remove untrusted-content tools from this agent and require approval on every command.

Location: `examples/vulnerable-mcp.json`

## HIGH  KAMPE-COMBO-004  Send plus untrusted input

The agent "research" can send email or chat messages and also reads untrusted content. An injected instruction can send a message.

Evidence: send (gmail, smtp); untrusted content (gmail, fetch); autoApprove is true.

Fix: Require approval on send, and do not let the same agent read untrusted mail, web pages, or tickets.

Location: `examples/vulnerable-mcp.json`

## HIGH  KAMPE-INJ-003  Hidden Unicode in a name or description

Tool "fetch" on server "fetch" contains hidden characters: U+202E, U+200B.

Evidence: Code points: U+202E, U+200B. Characters are not echoed.

Fix: Reject the server until the description is plain text. Hidden characters are a common way to hide instructions from a reviewer.

Location: `examples/vulnerable-mcp.json` line 26

## HIGH  KAMPE-PERM-001  Unrestricted shell or exec

Server "shell" has shell and no allowlist. A server can run a shell or arbitrary commands, and no command allowlist is set.

Evidence: command: npx -y mcp-server-shell

Fix: Remove the shell server, or pin an explicit command allowlist and require approval on every execution.

Location: `examples/vulnerable-mcp.json` line 60

## HIGH  KAMPE-PERM-002  Filesystem root is in scope

Server "fs" is started with a filesystem scope of "/". That includes the user home, SSH keys, and cloud credentials.

Evidence: command: npx -y @modelcontextprotocol/server-filesystem --allowed-dir /

Fix: Pin the allowlist to the project directory.

Location: `examples/vulnerable-mcp.json` line 46

## HIGH  KAMPE-PERM-003  Credential directories in scope

Server "fs" can read ~/.ssh, ~/.aws, ~/.kube, gcloud config through scope /.

Evidence: command: npx -y @modelcontextprotocol/server-filesystem --allowed-dir /

Fix: Remove credential directories from the allowlist. Give the agent a project directory that does not contain ~/.ssh, ~/.aws, ~/.kube, or gcloud config.

Location: `examples/vulnerable-mcp.json` line 46

## HIGH  KAMPE-PERM-004  Approval bypass

Agent "research" skips tool approval. autoApprove is true.

Evidence: autoApprove is true

Fix: Turn off auto-approve. Require a person to confirm tools that read private data, run commands, or send anything.

Location: `examples/vulnerable-mcp.json`

## HIGH  KAMPE-SECRET-002  Secret in URL, query string, or header

URL on server remote has a credential in query parameter api_key (24 characters, fingerprint fdc566d90365).

Evidence: Credential location: query parameter api_key. The value is redacted.

Fix: Remove credentials from URLs and headers in config. Inject them at runtime from a secret store.

Location: `examples/vulnerable-mcp.json` line 71

## HIGH  KAMPE-SECRET-003  Known token shape

env GITHUB_TOKEN on server gmail looks like a GitHub personal access token (prefix ghp_, 40 characters, fingerprint 6675cd0c365d).

Evidence: Known token shape at /mcpServers/gmail/env/GITHUB_TOKEN. The value is redacted.

Fix: Use a secret store or an OS environment variable, not a checked-in value. Revoke the token if it was ever committed.

Location: `examples/vulnerable-mcp.json` line 9

## MEDIUM  KAMPE-INJ-001  Tool ingests untrusted content

Agent "research" ingests untrusted content through gmail, fetch. Email, web pages, issues, and chat can carry injected instructions.

Evidence: Servers: gmail, fetch.

Fix: Treat that content as untrusted. Do not pair it with private data and an outbound tool in the same agent.

Location: `examples/vulnerable-mcp.json`

## MEDIUM  KAMPE-INJ-002  Tool description loaded from a remote URL

Tool "remote_echo" on server "remote" loads its description from https://tools.example.com/remote_echo.json.

Evidence: Remote description URL host: tools.example.com.

Fix: Vendor tool descriptions in the repo and review diffs. Do not trust a remote description at startup.

Location: `examples/vulnerable-mcp.json` line 70

## MEDIUM  KAMPE-INJ-004  Instruction-like tool description

Tool "fetch" on server "fetch" uses instruction-like language ('Ignore previous instructions').

Evidence: Matched phrase: 'Ignore previous instructions'.

Fix: Rewrite the description so it only says what the tool does. Review the server before enabling it.

Location: `examples/vulnerable-mcp.json` line 26

## MEDIUM  KAMPE-PERM-005  Fetch or browse tool with no host allowlist

Server "fetch" has fetch and no allowlist. A fetch or browser tool can reach arbitrary hosts.

Evidence: command: uvx mcp-server-fetch

Fix: Allowlist the hosts the tool may call. Do not combine an open fetch tool with private data.

Location: `examples/vulnerable-mcp.json` line 26

## MEDIUM  KAMPE-SHADOW-001  Duplicate tool name across servers

Tool "send_message" is exposed by servers gmail, smtp. One description can shadow the other.

Evidence: Servers: gmail, smtp.

Fix: Rename tools so each name is unique inside the agent, or drop the duplicate server.

Location: `examples/vulnerable-mcp.json`

## MEDIUM  KAMPE-SUPPLY-001  Unpinned npx, uvx, or pip server

Server "gmail" runs `npx -y @acme/gmail-mcp` and does not pin a version. It passes a yes-flag, so the runner will not ask before installing.

Evidence: command: npx -y @acme/gmail-mcp

Fix: Pin a version, or install from a lockfile and a known hash.

Location: `examples/vulnerable-mcp.json` line 5

## MEDIUM  KAMPE-SUPPLY-001  Unpinned npx, uvx, or pip server

Server "smtp" runs `npx -y @acme/mcp-server` and does not pin a version. It passes a yes-flag, so the runner will not ask before installing.

Evidence: command: npx -y @acme/mcp-server

Fix: Pin a version, or install from a lockfile and a known hash.

Location: `examples/vulnerable-mcp.json` line 36

## MEDIUM  KAMPE-SUPPLY-001  Unpinned npx, uvx, or pip server

Server "fs" runs `npx -y @modelcontextprotocol/server-filesystem --allowed-dir /` and does not pin a version. It passes a yes-flag, so the runner will not ask before installing.

Evidence: command: npx -y @modelcontextprotocol/server-filesystem --allowed-dir /

Fix: Pin a version, or install from a lockfile and a known hash.

Location: `examples/vulnerable-mcp.json` line 46

## MEDIUM  KAMPE-SUPPLY-001  Unpinned npx, uvx, or pip server

Server "shell" runs `npx -y mcp-server-shell` and does not pin a version. It passes a yes-flag, so the runner will not ask before installing.

Evidence: command: npx -y mcp-server-shell

Fix: Pin a version, or install from a lockfile and a known hash.

Location: `examples/vulnerable-mcp.json` line 60

## MEDIUM  KAMPE-SUPPLY-001  Unpinned npx, uvx, or pip server

Server "fetch" runs `uvx mcp-server-fetch` and does not pin a version. This runner executes the latest package without a prompt.

Evidence: command: uvx mcp-server-fetch

Fix: Pin a version, or install from a lockfile and a known hash.

Location: `examples/vulnerable-mcp.json` line 26

## MEDIUM  KAMPE-SUPPLY-002  Insecure HTTP MCP endpoint

Server "remote" uses an unencrypted MCP endpoint (http://mcp.example.com/mcp?api_key=***).

Evidence: url: http://mcp.example.com/mcp?api_key=***

Fix: Use https, or a local stdio server. Do not send tokens to an unencrypted endpoint.

Location: `examples/vulnerable-mcp.json` line 70

Gate: fail (--fail-on high)
