# Contributing to Kampe

Thanks for helping. Kampe is a defensive, read-only scanner, and a piece of the Phylakes, Mathena Labs' family of open-source AI security tools. Please read the [code of conduct](CODE_OF_CONDUCT.md) before participating.

Changes should keep the tool offline: no network calls, no exploit payloads, and no raw secrets in output, logs, or tests.

## Setup

Python 3.11 or newer.

```bash
pip install -e ".[dev]"
ruff check kampe tests
pytest
```

`kampe scan examples --no-write` exits 2 because the demo config is supposed to fail the default `high` gate.

## Adding a check

Checks are YAML in `rules/`. The catalog of known servers is `rules/catalog.yml`. Read [docs/checks.md](docs/checks.md) before adding one.

- A new token shape, instruction phrase, package pattern, or capability combination can land as data. Add a fixture-style case in `tests/test_checks.py` so `test_every_check_id_fires` still covers every id.
- A new `detect` kind needs a handler in `kampe/checks/engine.py` and a test.
- Put the id and a one-line description in `README.md` and `docs/checks.md`.
- Do not put a live token, a real private key, or a customer string in the repo. Sequential fakes such as `ghp_` followed by `0-9a-z` are enough. Tests must show that the fake value does not appear in any report format.

## Secrets

If you touch parsing or reporting, assume a value in `env`, a URL, or a header might be a secret. The report stores a fingerprint and a location. `kampe/scan.py` scrubs known token shapes out of the rendered report as a backstop. Do not log config bodies.

## Pull requests

- Keep the diff focused on one change.
- Run `ruff check kampe tests` and `pytest`.
- Say which check ids you added or changed, and paste a redacted sample if the wording of a finding changed.
- Do not publish to PyPI or push a release tag as part of a contribution. Maintainers cut releases separately.

## Issues

- A crash, a missed file, or a bad report: use the bug template.
- A new check: use the new-rule template, with a fake config and a suggested id.
- Anything else: use the feature template.
- A vulnerability: do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your work is licensed under the Apache License 2.0, the same license as the rest of the repository.
