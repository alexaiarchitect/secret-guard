# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-05

Repositories, plugins and telemetry as ways for a secret to leave, after a review of Claude Code 2.1.333 to 2.1.337,
its documentation of 2026-12-05 and the advisories and research listed below. Verified offline only: the live
plugin evals were not re-run (see `plugin-evals/LAST-RUN.md`).

### Added

- Audit checks for what a repository's own settings make Claude Code run or send without the trust dialog in
  `claude -p` runs (project settings, and local settings when git tracks them), by key, event and count only:
  SG407 (info) hooks, SG408 (medium) `*_BASE_URL`, proxy or `NODE_OPTIONS` in `env`, SG409 (medium) `apiKeyHelper`,
  `awsAuthRefresh`, `awsCredentialExport` or `gcpAuthRefresh`, SG410 (info) `enabledMcpjsonServers`. A command hook
  is named by its executable only when that is plainly a path; arguments, URLs and values are never shown.
- Audit SG014 (info): `permissions.blockReadsOutsideWorkingDirectories` is not on in any scope.
- Audit SG305 (info): `OTEL_LOG_TOOL_CONTENT`, `OTEL_LOG_TOOL_DETAILS`, `OTEL_LOG_USER_PROMPTS` or
  `OTEL_LOG_ASSISTANT_RESPONSES` is `1` in the shell, user or managed settings: telemetry captures tool output
  before the PostToolUse redaction.
- Setup: the deny rule `Read(//proc/**/environ)` in project, user and managed settings; `--target user
  --block-outside-reads` sets `permissions.blockReadsOutsideWorkingDirectories: true` (add-only: set when absent or
  false, a non-boolean value is left alone with a warning). The managed template sets the key.
- Guide: `references/untrusted-repos.md` (what a repository supplies runs before or without trust, the documented
  `claude -p` mitigations, the Rule of Two for CI on untrusted issues and pull requests, plugins and skills as
  dependencies, the fixed-in versions to stay above). `incident-response.md` gains the "a plugin or skill you
  installed ran code" branch, the OpenTelemetry collector as a place a value may sit, and the `claude purge`
  symlinked-history note; `ci-oidc.md` the Rule of Two; `runtime-injection.md` network secrets for cloud sessions.
- `docs/verified.md` entries N1 to N10; `dev/sources.json` watches the debug-your-config, headless and security
  docs pages, the Claude Code security advisories page, and two Anthropic articles; `tests/test_sync_2026_12_05.py`
  pins the facts this sync established.
- Hook cases for `/proc/<pid>/environ` variants (a literal pid, `$PPID`, a pid from a substitution, `xargs`,
  `thread-self` and per-thread `task/<tid>/` paths).

### Changed

- `docs/limits.md`, `SECURITY.md`, the README and the deploy guides: `--safe-mode` no longer described as unloading
  force-enabled plugins (the documentation says their hooks stay on from Claude Code 2.1.326; not tested here);
  `--bare` confirmed locally to skip an installed plugin's SessionStart hook; new limits for repository-supplied
  settings, other plugins' hooks rewriting settings (no ConfigChange hook is shipped) and telemetry.
- `templates/README.md` lists `strictKnownMarketplaces`/`blockedMarketplaces`, `disableSideloadFlags` and
  `strictPluginOnlyCustomization` as optional managed additions, each with its side effect.
- `docs/verified.md`: every quote re-matched against the 2026-12-05 pages; O1, P5, B2, B19 and B21 re-quoted (old
  wording kept as "Was"), B18 confirmed.
- CI and the shared pre-commit hooks use `alexaiarchitect/plugin-ci` v0.2.0 (was v0.1.0).

### Fixed

- The hook's `/proc/*/environ` pattern now also covers per-thread paths (`/proc/<pid>/task/<tid>/environ`).

Sources: Claude Code documentation (permissions, headless, debug-your-config, settings-reference, hooks, env-vars,
plugins/org, security, cloud-environments) and changelog, 2026-12-05; GitHub advisories GHSA-pq7j-f95f-qfcv
(CVE-2026-86063) and GHSA-gfvf-j8jh-jxxw (CVE-2026-103012); Check Point Research (CVE-2025-59536, CVE-2026-21852);
Microsoft Defender Security Research (Claude Code GitHub Action, 2026-06-05); AIR Security (Plugin4Shell,
2026-09-17; TrojanPony, 2026-11-26); PromptArmor (marketplace plugin hooks); Anthropic Engineering ("How we contain
Claude across products", 2026-05-25).

## [0.1.0] - 2026-12-01

First release: enforce, set up, audit and guide. Requires Claude Code 2.1.323 or later.

### Added

- **Hooks** (`hooks/`), each registered in exec form with an explicit timeout and `onFailure: "block"` (SessionStart:
  `continue`), bash 3.2 compatible, parsing their input with `jq`, falling back to `python3`, and blocking when
  neither is available:
  - `pre-tool-use.sh` (matcher `*`, MCP tools included) checks every string field of the tool input. It denies reads
    and writes of secret files (`.env` and variants, `.envrc`, `*.env`, keys and keystores, anything under
    `private/`, a top-level `secrets/` or `.secrets/`, `/run/secrets` and `/var/run/secrets`, SSH, cloud,
    Kubernetes, GitHub CLI, 1Password, Docker, database and package-manager credential stores, `credentials.json`,
    service-account JSON, `*.tfvars`, `*.tfstate`, `/proc/*/environ`), environment dumps (also inside `$(...)`,
    backticks and after `;`, `&&`, `||`, `|`), commands that print stored secrets (keychain, `secret-tool`, `pass`,
    cloud CLIs, `kubectl`, Vault and secret-manager CLIs, `terraform show|output|state pull`, `python -m dotenv`,
    `direnv export`, `git commit|tag|notes -F` on a secret file, key generation without `-out`/`-keyout`) unless their
    output goes to `/dev/null` or straight into a consuming command, printing of secret-named variables, interpreter
    code that reads the environment or a secret file, secret file names reaching `xargs`, `find -exec` over secret
    files, and recursive `grep`/`rg` sweeps over a folder holding secret files (the reason prints a ready-to-run
    command with the needed exclusions). A command that names a secret file anywhere as data and also runs a reader,
    interpreter, shell, `xargs` or a command from a variable is denied as a whole. Paths are normalised (`$PWD`, `~`,
    `//`, `/./`, `..`, `/private`, case) and literal `cd`/`pushd` are tracked; shell variables, `export`, `for` loops,
    quoted paths with spaces, globs inside the session folder and file symlinks are resolved. It looks through known
    secret-injecting launchers (`op run`, `doppler run`, `aws-vault exec`, `dotenv run`, `direnv exec` and others),
    container `run`/`exec ... sh -c` code, `git bisect run`, `npx -c` and `git submodule foreach`. Grep tool calls are
    rewritten with `updatedInput` to exclude secret files (names from `hooks/patterns/sweep-names.txt`) rather than
    denied. Certificate and public-key file names and certificate-inspecting `openssl` subcommands pass, as do
    templates such as `.env.example`, `npx dotenv-cli -e .env --` and `kubectl create secret --from-env-file` without
    `--dry-run`/`-o`. Commands over 256 KB, commands too complex to check, commands with more than 256 arguments
    that include a glob, expansion or symlink, and commands or paths with control bytes are denied. Edits to Claude
    Code settings files ask first. Deny reasons name the safe alternative. Every guard fails closed: an internal
    error, or a script that stops before completing, exits 2.
  - `post-tool-use.sh` reports credential-shaped values written by Write, Edit and NotebookEdit (file, line and
    pattern name, never the value), redacts credential-shaped text in Bash and PowerShell output, and withholds Grep
    result lines from secret files, all through `updatedToolOutput`.
  - `user-prompt-submit.sh` blocks a prompt holding a high-confidence credential shape (option `prompt_check`:
    `block`, `warn` or `off`).
  - `session-start.sh` adds the names-not-values rule to Claude's context and suggests the audit when no `.env` deny
    rule is found.
  - `selftest.sh`, used by the audit; it needs no temporary directory and exits 3 when it cannot run (for example
    inside the sandbox). Patterns are data in `hooks/patterns/`.
- **Plugin options** `extra_blocked_paths`, `allowed_paths` and `prompt_check` (`userConfig`).
- **Audit skill** (`/secret-guard:audit`, `skills/audit/scripts/audit.py`): read-only, with stable ids SG001 to SG603
  across permissions, hook and plugin health, sandbox, environment, red flags, git hygiene and managed settings; each
  finding names the scope that failed or satisfied it and the exact fix, and labels example paths as hypothetical or
  existing; `--json`; `--from-skill` (credits a plugin loaded for this session only, info SG112); exit codes 0, 1, 2
  and 3. It opens only settings files, `.mcp.json`, `CLAUDE.md`, the root `.gitignore`, pre-commit configurations and
  the plugin's `hooks/hooks.json`, after resolving the path; a file that is or links to a secret path, links outside
  its folder or has more than one hard link is reported (SG406) and not opened. Secret names are matched
  case-insensitively, `/run/secrets` paths count as secret, secret files and credential stores are checked by name
  only, and suspicious values are reported only as "looks like a credential (N chars)".
- **Setup skill** (`/secret-guard:setup`, `skills/setup/scripts/setup.py`): add-only merge of deny and ask rules,
  `.gitignore` lines (including `*.bak-*` for its own backups), the strict sandbox and credential `deny`/`mask`
  entries. The dry run (the default) previews only the entries it would add, with key paths and counts for what a
  file already holds, and never prints an existing value. `--apply` writes after a timestamped backup, never through
  a symlink (a linked settings file, `.gitignore` or `.claude` directory exits 2), and exits 2 with the command to
  re-run when a file is not writable. Targets `project`, `user` and `managed` (print-only, with `--ref` to pin the
  marketplace to a commit SHA).
- **Guide skill** (`/secret-guard:guide`) with references on asking by name, what the hooks block, macOS Keychain and
  Linux `secret-tool` wrappers, short-lived cloud logins, GitHub Actions OIDC, runtime injection, `${VAR}` in
  `.mcp.json`, and incident response.
- **Shared library** `lib/secret_guard/` (standard library only, Python 3.9+): rule catalogue, settings loading,
  rule matching, credential shapes, add-only merge and findings.
- **Templates** (`templates/`): project, user and managed settings (including `Read(//run/secrets/**)` and
  `Read(//var/run/secrets/**)`) and the team repository snippet, generated from the catalogue, with every key's documentation in `templates/README.md`.
- **Documentation**: README, deployment guides for individuals, teams and organisations, `docs/limits.md` (generated
  from the known-gaps table), `docs/improvement-loop.md` and the verified-facts ledger `docs/verified.md`.
- **Tests**: hook case tables (`must_block`, `must_pass`, `known_gaps`) run under `/bin/bash` 3.2 with `jq`, with the
  `python3` fallback and with neither; pytest suites for hooks, audit, setup, hygiene, eval layout, documentation and
  the development tools; live `claude plugin eval` cases in `plugin-evals/` with `LAST-RUN.md`.
- **Improvement-loop tooling** (`dev/`): `check_sources.py` with `sources.json` and a lock file, `measure.py` with the
  `metrics.json` baseline, `gen_limits.py`, `write_last_run.py`, and the weekly `sources-watch.yml` workflow.
- Repository scaffold: plugin and marketplace manifests, icon, licence, security and contribution policies, issue
  forms, CI caller workflow using `alexaiarchitect/plugin-ci`, Scorecard workflow, Dependabot, pre-commit
  configuration, gitleaks and skill-scanner policy files.
