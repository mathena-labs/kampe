# Security policy

Kampe is a defensive config auditor and part of the Phylakes, Mathena Labs' open-source AI security tools. It reads files you point it at. It does not connect to MCP servers, send exploits, or bypass another system's controls.

Use it on configs you are allowed to audit. Do not use findings, or the examples, as instructions for attacking a system you do not own.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/mathena-labs/kampe/security/advisories/new) for this repository.

Do not open a public issue that contains a live token, a private key, or an unredacted config. If you need to show a finding, replace the secret with a fake of the same shape and include the Kampe fingerprint only.

What helps a report:

- Kampe version (`kampe --version`) and the command you ran
- The check id, if one fired when it should not have, or the config shape if a real issue was missed
- Whether a secret value appeared in terminal output, Markdown, JSON, SARIF, or a log

A missed detection is a bug. A printed secret is a vulnerability. Kampe's promise is that output contains the type, the location, and a fingerprint, never the raw value.

## What Kampe will not do

- No default or hidden network calls
- No live tool listing in v0.1
- No exploit payloads shipped as "checks"
- No account, API key, or model required to scan

If a future version adds an optional live listing, it will be off unless you pass an explicit flag.
