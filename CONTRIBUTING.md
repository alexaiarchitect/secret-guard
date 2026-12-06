# Contributing

Thank you for helping make secret-guard better.

## How contributions work

**Pull requests are accepted only from maintainers.** The repository restricts pull request creation to
collaborators, so a pull request from outside the maintainer team cannot be opened.

Contributions from everyone else come through issues, using the forms in `.github/ISSUE_TEMPLATE/`:

- **Bypass report**: a command or tool call that should have been blocked and was not. Never paste a real secret.
  A working bypass that exposes secrets goes to private vulnerability reporting instead (see `SECURITY.md`).
- **False positive**: a command or path that was blocked but should not have been.
- **Friction**: anything that makes the plugin harder to use than it needs to be.

Each accepted report becomes a test case, so a reproducible command, the tool name and the versions involved help most.
Blank issues are disabled.

## Running the checks locally

From the repository root:

```bash
python3 -m pytest tests -q          # tests (Python 3.9+, pytest 8+)
claude plugin validate . --strict   # plugin and marketplace manifests
pre-commit run --all-files          # linters and scanners, once .pre-commit-config.yaml is added
```

After editing a file in `hooks/patterns/`, run `python3 dev/compile_patterns.py`: the hooks load the precompiled
`hooks/patterns/compiled.sh`, and the tests fail while it is stale.

Install the test dependency with `python3 -m pip install 'pytest>=8'` if you do not have it.

## Rules for maintainers

- The hooks, setup, audit and guide never print secret values: names, lengths and at most the first four characters.
- Nothing in the plugin makes network calls or collects telemetry.
- Setup only adds rules; it never removes or loosens one.
- Every fixture secret is obviously fake, such as `sk_test_DEMO_ONLY_0000`.
- A fact about Claude Code that the design relies on goes into `docs/verified.md` with its source URL and check date.
