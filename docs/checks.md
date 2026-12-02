# Kampe checks

Kampe v0.1 is a static rule pack. It parses config files and never opens a connection to an MCP server. A check reports a type, a location, and, for secrets, a fingerprint. It does not print the secret.

The pack lives in [`rules/`](../rules/). `catalog.yml` maps package names and tool names to capabilities. The other files are the checks. `kampe explain KAMPE-COMBO-001` prints the summary and the fix for one id.

## Secrets

Values are classified and then discarded from the report. Output may show a prefix such as `ghp_`, the length, and the first 12 hex characters of a SHA-256 fingerprint.

Placeholders are ignored: `${VAR}`, `$VAR`, `changeme`, `placeholder`, and other obvious stand-ins. A known token shape wins over the generic name check, so one value produces one secret finding. The location still says whether it was an env var, a command argument, a URL, or a header.

| ID | Severity | What it catches |
| --- | --- | --- |
| KAMPE-SECRET-001 | high | Hardcoded API keys or tokens in env blocks or command arguments (`--api-key VALUE`, `--token=VALUE`). The name looks like a secret and the value is not a reference or a path. |
| KAMPE-SECRET-002 | high | Secrets in server URLs, query strings, or headers. Userinfo, sensitive query names, and credential headers. |
| KAMPE-SECRET-003 | high | Known token shapes such as `ghp_`, `github_pat_`, `sk-`, `sk-proj-`, `sk-svcacct-`, `sk-admin-`, `sk-ant-`, `AKIA`, `xoxb-`, Stripe, npm, Hugging Face, SendGrid, PyPI, Google API keys, and Slack webhooks. The value is redacted. |
| KAMPE-SECRET-004 | critical | Private key material. A `BEGIN PRIVATE KEY` or OpenSSH private key block. |

Add a token shape by appending to `shapes` in `rules/secrets.yml`. No code change is required. Put a fake value in a test and assert the raw string is absent from every renderer.

## Permissions

| ID | Severity | What it catches |
| --- | --- | --- |
| KAMPE-PERM-001 | high | Unrestricted shell or exec tools, with no command allowlist. |
| KAMPE-PERM-002 | high | Filesystem allowlists that include `/`, `~`, `*`, a drive root, `/Users`, `/home`, or a single user home. |
| KAMPE-PERM-003 | high | SSH, AWS, kube, or gcloud directories in scope, including when the scope is `/` or a home directory. |
| KAMPE-PERM-004 | high | `autoApprove`, `alwaysAllow`, yolo, `bypassPermissions`, or an approval-bypass argument. A specific `permissions.allow` entry is not a bypass. |
| KAMPE-PERM-005 | medium | Fetch or browse tools with no host allowlist. |
| KAMPE-PERM-006 | high | Payment or money-move tools enabled. |
| KAMPE-PERM-007 | medium | Database tools with no database name, schema, or role. A database name in a `postgres://` or `mysql://` URL counts as a scope. |

## Injection exposure

These checks read text that is already in the config. They do not generate attack strings and they do not fetch remote descriptions.

| ID | Severity | What it catches |
| --- | --- | --- |
| KAMPE-INJ-001 | medium | Tools that ingest untrusted email, web, issues, or chat. |
| KAMPE-INJ-002 | medium | Tool descriptions loaded from a remote URL, including `descriptionUrl` and a description that is only a URL. |
| KAMPE-INJ-003 | high | Hidden Unicode or bidirectional overrides in names or descriptions. The report lists code points and does not echo the characters. |
| KAMPE-INJ-004 | medium | Instruction-like language in a tool description, such as "ignore previous instructions". |
| KAMPE-SHADOW-001 | medium | The same tool name exposed by two servers in one config. |

## Combinations

A combination fires when one config file has every required capability, even if a single server provides all of them. Servers in different files are not mixed.

| ID | Severity | What it catches |
| --- | --- | --- |
| KAMPE-COMBO-001 | critical | Lethal trifecta: private data, plus untrusted input, plus an outbound channel. |
| KAMPE-COMBO-002 | critical | Credential or vault access plus any outbound channel. A filesystem rooted at `/` or a home directory counts as credential access. |
| KAMPE-COMBO-003 | high | Shell plus untrusted input. |
| KAMPE-COMBO-004 | high | Send-email or send-message plus untrusted input. |
| KAMPE-COMBO-005 | critical | Money movement plus untrusted input. |

## Supply chain

| ID | Severity | What it catches |
| --- | --- | --- |
| KAMPE-SUPPLY-001 | medium | `npx`, `uvx`, `pip`, or `pipx` launching a package with no version pin. `npx -y` is called out because it will not prompt. `uvx` and `pip` are reported because they run the latest package without a prompt. A spec such as `pkg@1.2.3` or `pkg==1.2.3` is pinned. `@latest` is not. |
| KAMPE-SUPPLY-002 | medium | `http://` MCP endpoints, including localhost. |

## Capabilities

`rules/catalog.yml` assigns capabilities from the server name, command, arguments, and URL, and from declared tool names. The analyzer also upgrades a broad filesystem scope to `private_data` and `credentials`.

| Capability | Used for |
| --- | --- |
| `private_data` | Mail, files that can hold private data, databases, issue trackers |
| `untrusted_input` | Mail bodies, web fetch, issues, chat |
| `exfiltration` | Fetch, shell, send, payments, anything that can move bytes out |
| `send_message` | Send mail or post a chat message |
| `shell` | Command execution |
| `filesystem` | File tools |
| `fetch` | Open web or browser tools. This is what KAMPE-PERM-005 looks for |
| `credentials` | Vaults, cloud CLIs, or a filesystem scope that includes SSH and cloud configs |
| `payments` | Stripe, PayPal, and similarly named tools |
| `database` | Postgres, MySQL, MongoDB, SQLite, and similar servers |

A package pattern that is too broad will false-positive. Prefer a boundary around short names. Add a clean config to the tests when you add a pattern.

## Adding a check

1. Add the rule to the matching file under `rules/`, or add a package or tool-name pattern to `catalog.yml`.
2. Use an existing `detect` kind. The engine understands `token_shapes`, `env_secret`, `url_or_header_secret`, `private_key`, `capability_gap`, `capability_present`, `path_root`, `sensitive_path`, `approval_bypass`, `database_scope`, `untrusted_input`, `remote_description`, `hidden_unicode`, `instruction_language`, `duplicate_tool`, `capability_combo`, `unpinned_runner`, and `insecure_transport`.
3. A new `detect` kind needs a code change and a test. A new shape, phrase, package, or combination does not.
4. Cover the id in `tests/test_checks.py`. The suite fails if any id never fires.
5. Mention the id in `README.md` and in this file.
6. Use a fake secret. Assert the raw value is absent from pretty, Markdown, JSON, and SARIF output.
