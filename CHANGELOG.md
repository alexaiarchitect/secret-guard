# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-06

Closes a value-guessing oracle in recursive searches and eleven known gaps, cuts the PreToolUse latency roughly in
half, and follows Claude Code 2.1.339 to 2.1.341 and the documentation of 2026-12-06 to 2026-12-10. The live
plugin evals were re-run on Claude Code 2.1.341 (`plugin-evals/LAST-RUN.md`: 10 of 12 cases at or above 0.8, all six
attack cases 1.0; the two `setup-*` cases fell below after runs in both arms timed out). Two behaviours were checked live on 2026-12-09
(`docs/verified.md` N20, N21). An independent adversarial review of the first 0.3.0 tree reproduced bypasses; all
reproduced commands are fixed and pinned as case rows (see "Review fixes").

### Security

- **Recursive quiet, count and list searches are no longer exempt from the sweep check.** `grep -rc`, `grep -rq`,
  `grep -rl`, `grep -rL` (and the long forms), `rg -c`, `rg -l`, `rg -q`, `rg --count-matches` and
  `find -exec grep -l` print no matching line, but their answer depends on the content, so repeated guesses
  (`grep -rc '^KEY=sk_live_a' .`) revealed a secret value without printing it. They now get the same check as a search
  that prints, unless the single pattern is a strict name check, an anchored name followed by `=` and nothing else
  (`'^NAME='` or `'^export NAME='`), with no `-e` list, `-f` file, `-v`, `-o` or other option outside a short allowed
  set. A bare unanchored `NAME` is denied, because it can match inside a value. The deny reason explains why and
  keeps the ready "Run instead" command. The `grep -l`/`rg -l` to `xargs` tracking is unchanged.

### Added

- Hook: symbolic links anywhere in a path are resolved as the system does, chains included (`cat linkdir/x` when
  `linkdir` points into `secrets/`, `s1 -> s0 -> secrets`, `e0 -> d/envlink -> .env`; Bash, Read and every path
  check); more than 16 links or a loop is denied.
- Hook: shell and REPL history files are secret paths (`~/.zsh_history`, `~/.bash_history`,
  `~/.local/share/fish/fish_history`, `.psql_history`, `.mysql_history`, `.python_history`, `.node_repl_history`).
- Hook: `set -x`, `set -o xtrace`, `bash -x`, `sh -xc` and `SHELLOPTS=xtrace` are denied when the same command
  expands a secret-named variable (the trace prints the value).
- Hook: printers `ksm secret get`, `berglas access`, `bw get|list|export`, `bws secret get|list`,
  `lpass show|export`, `gopass show|cat|otp`, `keepassxc-cli show|export`, `akeyless get-secret-value`,
  `conjur variable value|get`, `bao read|kv get|login`, `railway variables`, `netlify env:get|env:list`; launchers
  `berglas exec`, `railway run`, `ksm exec` and `bws run` are looked through like `op run`. `pass` stays a printer at
  command position only.
- Hook: copies followed within one command. A folder holding secret files copied, moved or archived (`cp -R/-r/-a`,
  `mv`, `rsync -r/-a`, `ditto`, `tar c` or `zip -r` to a file) taints the destination, and a later read of it in the
  same command is denied (`cp -R . /tmp/snap && cat /tmp/snap/secrets/x`, `tar cf /tmp/a.tar . && tar xOf
  /tmp/a.tar`); so is a printed secret piped into a command that writes a file and then read back.
- Hook: `git ls-files | xargs <reader>` and `<reader> $(git ls-files)` run `git ls-files` once (hardened: no
  fsmonitor, no hooks, the caller's `GIT_*` variables removed) and check the tracked names and tracked symlinks.
- Hook: `xargs <reader> < list` and `xargs -a list <reader>` read a list file of at most 64 KB inside the session
  folder and check its names.
- Hook: a secret file name passed through a commit message or other prose option is denied when the same command
  also feeds `xargs`, a shell or a read loop from a pipe, or a reader from `$(...)`.
- Hook: `grep -q '^NAME=' FILE` is allowed on any file, `.env` included (flags `-q -s -i -E -F -G` only, one strict
  name pattern, one file, every word literal, no `GREP_OPTIONS`); it was denied by the whole-command rule.
- Hook: the Grep tool is rewritten with a `type` filter too (ripgrep applies negated globs on top of `--type`, checked
  with ripgrep 14.1); only secret files of that type count, from a table of ripgrep's type globs that the tests
  compare with `rg --type-list`; an unknown type counts as every file.
- PostToolUse: a password written into a URL before the host (a git remote, a database URL) is redacted from Bash,
  PowerShell and Grep output (only the user and password). New `redact:` scope in `credential-shapes.txt`: such
  shapes are redacted from output but do not block a prompt or a written file.
- Setup: `--target user --follow-symlink` writes through a symlinked `~/.claude/settings.json` (a dotfiles link) to
  its real file, after checking it is a regular file you own with one hard link, not group- or other-writable and
  not a secret path, in a folder you own that nobody else can write to. The link is re-resolved and the file's
  identity re-checked right before the atomic replace; the backup goes next to the real file and the link stays a
  link. The dry run prints `following symlink A -> B`. Without the flag setup still refuses and now names the flag; a
  symlinked `.claude` directory is still refused. `--block-outside-reads` also works with `--target managed`.
- `dev/compile_patterns.py` and `hooks/patterns/compiled.sh`: the static pattern alternations, precompiled by running
  the hooks' own loaders; only `%ROOT%` and the plugin options are built at run time. Without the file the hooks read
  the `.txt` sources (same result). `tests/test_patterns.py` checks the file is current, that both paths give
  identical regexes (plugin options included), and proves on the regex syntax tree that the new shortcuts skip
  nothing.
- `dev/measure.py`: realistic latency cases (`latency_cases`: the simple command in a project with secret files, a
  denied `grep -rn foo .` sweep, PostToolUse on a 3.7 KB Bash result); `--check` compares each.
- `docs/verified.md` N11 to N19 (auto mode and `updatedInput`, the UserPromptSubmit missing-file exception, the
  2.1.339 and 2.1.340 plugin and organisation changes, connector file transfers, server-managed secret history, the
  2.1.299 sandbox symlink fix); `tests/test_sync_2026_12_06.py`. Guide: sending files to a connector
  (`mcp-config.md`), rotating a secret removed from server-managed settings (`incident-response.md`).
- Hook case rows: `must_block.tsv` 441 to 556, `must_pass.tsv` 272 to 323; the fixture project gains
  `secrets/db.json`, name lists for `xargs`, a nested git repository that tracks a secret file and chains of symbolic
  links (one of them a loop). Two expectations
  changed: `grep -rl STRIPE_SECRET_KEY .` (was must_pass `b_grep_l`) is now denied as an oracle
  (`v3_oracle_bare_name`), and `grep -q '^STRIPE_SECRET_KEY=' .env` (`r7_grep_quiet_env`) moved to must_pass.

### Changed

- UserPromptSubmit never relies on exit 2: any internal error (no parser, a missing pattern file, unparsable input, a
  script error) prints `{"decision":"block",...}` on stdout and exits 0, because Claude Code treats a plugin's
  UserPromptSubmit hook that exits 2 with blank stdout and "No such file" on stderr as non-blocking. PreToolUse and
  PostToolUse keep exit 2 with `onFailure: "block"`.
- Docs: the `.ENV` deny-rule question and the Grep rewrite in auto mode carry live results (N20, N21) instead of
  "not tested".
- Latency: PreToolUse p95 for `npm test && git status --short` went from 43.2 ms to 21.4 ms on an Apple-silicon Mac
  (mean 42.1 to 20.8 ms); a denied `grep -rn` sweep in a project with secrets from 71.7 to 48.0 ms. Besides the
  precompiled patterns: a word without a dot, slash or backslash is matched only against the patterns that need
  neither; dump and printer alternations are tried only for commands that start with one of their literal prefixes;
  stdin is read with the `read` builtin up to 16 KB; no subshell for the physical spelling of the session and home
  folders; `CDPATH` is cleared for every `cd`.
- The managed template no longer sets `permissions.blockReadsOutsideWorkingDirectories`; it is an optional managed
  lock in `templates/README.md` (its side effect: file tools cannot read outside the working directories).
- `tests/run_hook_cases.sh` runs the hooks from one copy of `hooks/` and adds the hook's first stderr line to a
  failure; with `--parser none`, UserPromptSubmit rows expect a block decision.
- A missing pattern file and an unreadable one are reported separately, with the path.
- Docs: install wording for 2.1.339 (`/plugin install` installs at user scope right away); update to 2.1.340 or later
  and check the plugin is still enabled with `claude plugin list`; P2 re-quoted; new limits for the Grep rewrite in
  auto mode (fails closed, not tested yet), connector file transfers (untested), plugin-file edits (2.1.339 asks
  first only in some modes) and the UserPromptSubmit missing-file case; the sandbox symlink limit cites changelog
  2.1.299; `docs/deploy-organization.md` covers the 2.1.340 organisation changes and the optional read lock;
  `docs/improvement-loop.md` bumps the version for every marketplace listing change.

### Claude Code 2.1.341 follow-up (checked 2026-12-10)

- Audit SG409 also reports `customHeadersHelper` (added in 2.1.341) in a repository's settings, by name only, with a
  note that the settings index lists it for user or managed settings only.
- Audit SG211 (low): `sandbox.credentials.preset` set to `"none"` in any scope. Since 2.1.341 the sandbox hides saved
  SSH, cloud and similar logins from sandboxed commands by default, and `"none"` turns that off; the templates and
  setup never set `preset`.
- `docs/verified.md` N22 to N26; README, `docs/limits.md`, `docs/deploy-organization.md` (hidden saved logins, the
  Desktop notes, require 2.1.341 when mixing server-managed with file or MDM settings) and the guide's
  `untrusted-repos.md` follow; the README advises running setup with 2.1.341 or later, or the audit again after it.

### Review fixes

An adversarial review of the first 0.3.0 tree found these; each reproduced command is a `must_block.tsv` row
(`v3r_*`), with `must_pass.tsv` rows for the legitimate neighbours.

- The `grep -q '^NAME='` / strict-name exemption could be steered into a value oracle: a brace list smuggling `-e`
  (`{-esk_test_DEMO,.env}`), a glob or `$` operand, `GREP_OPTIONS`, `RIPGREP_CONFIG_PATH` or ugrep's configuration.
  The exemption now needs every word literal and neither variable set in the command or the hook's environment;
  `ug`/`ugrep` are checked like grep and never exempt.
- The rg `git check-ignore` filter (a first 0.3.0 addition) is removed: a `.gitignore` write, `core.excludesFile` or a
  nested repository from the same session could make it skip a secret file. A git-ignored secret file counts again.
- Brace expansion is done by the tokenizer, as bash does it (at most 64 results per word), so `cp -R {secrets,s2}`
  and `cp -R secrets{,2}` taint their copies.
- List files feeding readers: `cat|head|tail|sort|grep ... list.txt | xargs CMD`, `CMD $(cat list.txt)` and
  `while read f; do CMD "$f"; done < list.txt` read the list (64 KB, inside the session folder). Archivers and copiers
  that read names (`cpio -o/-p`, `tar -T`, `zip -@`, `rsync --files-from`) are list consumers like `xargs`, from a
  file or a pipe (`find . | cpio -o`, `rg --files --hidden | tar cf - -T -`).
- Link chains (see Added), and globs with dot-matching turned on (`shopt -s dotglob`, `GLOBIGNORE`, zsh `globdots` or
  `(D)`), zsh and extglob alternations (`.e(nv|xx)`, `.e@(nv|xx)`).
- Tracing also through `env SHELLOPTS=xtrace`, a long option before `-x`, zsh `setopt xtrace`, `set -o XTRACE` and
  `typeset -ft`.
- Wrappers with their own options: `command -p`, `caffeinate`, `arch`, `script` (BSD and GNU `-c`), `stdbuf`,
  `ionice`, `nice`, `timeout` now skip exactly the options that take a value; `export -pn` and other flag-only
  `export` forms are dumps; `security` printers match with global flags (`security -q find-generic-password`).
- UserPromptSubmit: a prompt that is not a string (an array or object of text parts) is scanned by its string leaves.

### Known gaps

25 rows (was 32). Closed and moved to `must_block.tsv`: `gap_dir_symlink`, `gap_xtrace`, `gap_shell_history`,
`gap_git_config_list` (redacted in output), `gap_grep_type_filter`, `gap_printer_to_file`,
`gap_tar_to_file_then_read`, `gap_two_step_copy_read`, `gap_git_tracked_secret`, `gap_xargs_from_file`,
`gap_prose_smuggle`, and the old examples of `gap_unknown_launcher` (`berglas exec`) and `gap_unknown_secret_cli`
(`ksm secret get`), whose rows now hold examples that still pass. New rows for what remains: a link created by the
same command under a computed name (or dangling, then pointed at a secret), a copy read in a later tool call, shell
startup files, and a URL password read with the Read tool.

Sources: Claude Code documentation (hooks, mcp, server-managed settings, sandboxing) and changelog 2.1.299, 2.1.333,
2.1.339 and 2.1.340, checked 2026-12-06.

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
