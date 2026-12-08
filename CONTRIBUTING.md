# Contributing

Thank you for your interest in improving AREI. Issues and pull requests are welcome.

## Development setup

```sh
git clone https://github.com/Jerlshin/arei.git
cd arei
uv sync --locked                 # creates .venv with the locked dependencies, ruff and pytest
uv run pytest -q
uv run ruff check src tests scripts
```

Install `sops` and `age` to run the vault tests; without them those tests are skipped locally (CI requires them).

## Guidelines

- **Fix the implementation, not the test.** A failing test is evidence. Do not weaken an assertion, skip a case or widen a tolerance to make it pass.
- **Tests must stay self-contained.** No real credentials, network access, paid services or installed agents. Build everything under `tmp_path` and use the fixtures in `tests/conftest.py`. Synthetic credential values carry a `gitleaks:allow` marker.
- **Keep the guarantees honest.** Changes to transactions, ownership, credential handling or isolation need tests for the failure paths, and docs that describe exactly what is and is not guaranteed.
- **Own only what AREI writes.** Any change to native files must preserve unrelated content byte-for-byte or semantically, and must pass the invariant proof.
- **Never print secrets.** Error messages name files and JSON paths, not values.
- **Cross-platform.** Code must work on macOS, Linux and native Windows. Mark POSIX-only tests with `posix_only` and give Windows a defined (possibly fail-closed) behaviour.
- **No new services.** AREI stays a command-line tool without daemons, proxies or databases beyond SQLite files.

## Before opening a pull request

```sh
uv run ruff check src tests scripts
uv run pytest -q
python scripts/privacy_check.py
gitleaks git --redact .          # https://github.com/gitleaks/gitleaks
```

Describe the behaviour change, how it was tested, and any documentation updated. Update `CHANGELOG.md` under an `Unreleased` heading.

## Licence

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
