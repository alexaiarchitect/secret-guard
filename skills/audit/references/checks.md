# Audit checks

Every check the audit runs, by stable id. Ids never change meaning; a retired check keeps its id reserved.
"Probe" is what the audit asks of the settings in force; a rule in any scope that answers yes satisfies it,
except under managed `allowManagedPermissionRulesOnly`, when only managed rules count (SG603).

Bands: SG0xx project permissions, SG1xx hook and plugin health, SG2xx sandbox, SG3xx environment, SG4xx red
flags, SG5xx git hygiene, SG6xx organisation and managed settings.

Findings that probe paths list them as `example_paths` (JSON) or "Hypothetical example paths" (text): invented
paths that show the gap, never files found on disk. Files or stores that really exist, found by name only, are
listed separately as `existing` / "Exists here".

## SG0xx: permissions

| Id | Severity | Probe | Fix |
|---|---|---|---|
| SG001 | high | `Read` denied for `<project>/.env` and `<project>/.env.local` | `Read(./.env)`, `Read(./.env.*)` |
| SG002 | high | any `Read` deny covers a project secret file, or `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` in shell, user or managed settings | the Read deny rules; `@file` mentions bypass every hook |
| SG003 | high | `Read` denied for a top-level `<project>/secrets/...` (a source folder named `secrets` elsewhere is not treated as secret) | `Read(./secrets/**)` |
| SG004 | high | `Read` denied for `*.pem` and `*.key` at the root and nested | `Read(./**/*.pem)`, `Read(./**/*.key)` |
| SG005 | high | `Read` denied inside `~/.aws`, `~/.ssh`, `~/.kube`, `~/.azure`, `~/.config/gcloud` | `Read(~/.aws/**)` and so on |
| SG006 | medium | `Read` denied for `~/.netrc`, `~/.npmrc`, `~/.git-credentials`, `~/.docker/config.json` | one rule each |
| SG007 | high | `env` and `printenv` match a Bash deny rule | `Bash(env)`, `Bash(printenv *)` and the exact dump forms; never `Bash(env *)` |
| SG008 | medium | `curl ...` and `wget ...` match a Bash deny rule | `Bash(curl *)`, `Bash(wget *)` plus the sandbox allowlist |
| SG009 | medium | `git push origin main` matches an ask or deny rule | `Bash(git push *)` in `ask` |
| SG010 | medium | a whole-tool `WebFetch` ask or deny rule | `WebFetch` in `ask` |
| SG011 | medium | no `Read(/x)`-style rule in user settings | rewrite as `~/x` or `//x` |
| SG012 | medium | `Read` denied for nested `app/.env` and `app/.env.production` | `Read(./**/.env)`, `Read(./**/.env.*)` |
| SG013 | medium | `Read` denied for a top-level `.secrets/` and for `.htpasswd` at any depth | `Read(./.secrets/**)`, `Read(./**/.htpasswd)` |
| SG014 | info | `permissions.blockReadsOutsideWorkingDirectories` is `true` in some scope (a `true` in any file applies; v2.1.257+); optional | setup `--target user --block-outside-reads`, or managed settings (`--target managed --block-outside-reads`) |

## SG1xx: hooks and the plugin

| Id | Severity | Probe | Fix |
|---|---|---|---|
| SG101 | high | `secret-guard@alexaiarchitect-secret-guard` enabled in some scope, or a PreToolUse settings hook | install the plugin |
| SG102 | info | a settings hook guards the project but the plugin is not enabled | install the plugin |
| SG103 | high | every settings hook script that resolves to a path exists and is executable | restore, `chmod +x` |
| SG104 | medium | `jq` is on PATH (hooks fall back to python3, else block) | install jq |
| SG105 | high | `hooks/selftest.sh` exits 0; exit 1 is this finding, exit 3 (could not run here, e.g. in the sandbox) is reported as skipped, a missing script is medium | run it and fix what it reports |
| SG106 | high | no `disableAllHooks: true`, or the plugin is force-enabled in managed settings | remove the key |
| SG109 | medium | enabled in project settings and the marketplace is declared in `extraKnownMarketplaces` | add the team snippet |
| SG110 | high | the plugin is not set to `false` in the highest scope that mentions it | remove the `false` |
| SG111 | info | enabled only in project settings: each clone must run the install command | `claude plugin install ... --scope project` |
| SG112 | info | with `--from-skill`: the plugin is loaded in this session (its hooks.json registers PreToolUse) but no settings file enables it; not credited if `disableAllHooks` or `allowManagedHooksOnly` would stop it | install it so every session loads it |

## SG2xx: sandbox

| Id | Severity | Probe | Fix |
|---|---|---|---|
| SG201 | high | effective `sandbox.enabled` is `true` | setup `--target user` |
| SG202 | medium | effective `sandbox.failIfUnavailable` is `true` | setup `--target user` |
| SG203 | medium | effective `sandbox.allowUnsandboxedCommands` is `false` (a user `false` holds against a project `true`) | setup `--target user` |
| SG204 | medium | each core home store is in `credentials.files`, `filesystem.denyRead`, or a `Read` deny rule (those feed `denyRead`) | `credentials.files` deny entries |
| SG205 | low | at least one `credentials.envVars` entry | `--env-var NAME[:deny or mask[:hosts]]` |
| SG206 | low | `network.allowedDomains` set somewhere | `--allow-domain` |
| SG207 | medium | no `mask` entry and no `tlsTerminate` in project or local settings (ignored there) | move to user settings |
| SG208 | medium | a `mask` entry in user or managed settings has `tlsTerminate` beside it | add `tlsTerminate: {}` (experimental) |
| SG209 | medium | `sandbox.enabled`, `failIfUnavailable`, `allowUnsandboxedCommands` hold booleans in every scope (setup never rewrites another type; it warns) | set true or false by hand |
| SG210 | medium | every `sandbox.credentials` entry has mode `deny` or `mask` (entries are named by index, never by value) | fix the mode by hand |
| SG211 | low | no scope sets `sandbox.credentials.preset` to `"none"`, which since Claude Code 2.1.341 lets sandboxed commands read saved SSH, cloud and similar logins again (honoured from user and managed settings; a project or local value is reported as ignored) | remove it; re-allow one location with `sandbox.filesystem.allowRead` in user settings |
| SG212 | medium | with the sandbox on, every secret-named file the audit finds in the project (names only, never opened) is in `sandbox.filesystem.denyRead` (any scope; `./` entries in project or local settings) or covered by a Read deny rule. A hard link to a denied file is not covered by `denyRead` (tested on Claude Code 2.1.341) | `setup --target project` adds `denyRead` entries for the files it finds |

## SG3xx: environment

| Id | Severity | Probe | Fix |
|---|---|---|---|
| SG301 | medium | `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` set in the shell or a settings `env` | profile line printed by setup |
| SG302 | info | scrub on, and `GITHUB_TOKEN` or `GH_TOKEN` has no deny or mask entry in `sandbox.credentials.envVars` (names only the uncovered ones; passes when both are covered) | `--env-var` for each uncovered name |
| SG303 | high | no `ANTHROPIC_API_KEY` key in any settings `env` | remove it; use a helper or login |
| SG304 | low | `CLAUDE_CODE_DISABLE_FILE_MENTIONS` not in project or local `env` (ignored there) | set it in shell or user settings |
| SG305 | info | none of `OTEL_LOG_TOOL_CONTENT`, `OTEL_LOG_TOOL_DETAILS`, `OTEL_LOG_USER_PROMPTS`, `OTEL_LOG_ASSISTANT_RESPONSES` is `1` in the shell, user or managed `env` (telemetry captures tool output before PostToolUse redaction) | turn them off unless the collector may hold secrets |
| SG306 | info | `CLAUDE_CODE_DISABLE_FILE_MENTIONS` is set in the shell, user or managed `env`. Without it, secret-guard's prompt hook still blocks a prompt that @-mentions a secret file | optional: `setup --target user --disable-file-mentions` |

## SG4xx: red flags

Values are classified by shape in memory; the report gives the key, the location and the length only.

| Id | Severity | Probe | Fix |
|---|---|---|---|
| SG401 | high | no credential-shaped string in `.mcp.json` (`${VAR}` references are fine) | use `${VAR}`; rotate |
| SG402 | high | no credential-shaped value in any settings `env` | move it out; rotate |
| SG403 | high | no credential-shaped value in `CLAUDE.md`, `.claude/CLAUDE.md`, `CLAUDE.local.md`, `~/.claude/CLAUDE.md` | name, not value; rotate |
| SG404 | medium | `enableAllProjectMcpServers` is not `true` in any scope | approve servers one by one |
| SG405 | low | no `.claudeignore` (it has no effect) | move entries into `Read` deny rules |
| SG406 | high | (medium when the target is merely outside its folder;) no file the audit reads (settings in every scope, managed drop-ins, `.mcp.json`, every `CLAUDE.md`, `.gitignore`, pre-commit configs) is a symlink to a secret, a symlink out of its folder, or a hard link; such a file is reported and not opened | replace the link with a real file |

### Repository-supplied settings (SG407 to SG410)

These read the settings a repository supplies: `.claude/settings.json`, and `.claude/settings.local.json` when git
tracks it (Claude Code then treats it as repository-supplied too). An untracked local file is your own and is not
reported. Hooks, the `env` block and helper commands from these files run in `claude -p` and SDK runs, and in a
folder whose parent you trusted, without the workspace trust dialog. Findings name keys, event names, counts and,
for a command hook, its executable only when it is plainly a path; never arguments, URLs or values. If you wrote
the settings yourself, the info findings need no action.

| Id | Severity | Probe | Fix |
|---|---|---|---|
| SG407 | info | no `hooks` in repository-supplied settings | review each script; `claude -p` with `--setting-sources user` or `--settings '{"disableAllHooks": true}'` (guide: untrusted-repos.md) |
| SG408 | medium | no repository `env` entry named `*_BASE_URL`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` or `NODE_OPTIONS` (any case) | remove it unless you set it; set such variables in your shell or user settings |
| SG409 | medium | no `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `gcpAuthRefresh` or `customHeadersHelper` in repository settings (`customHeadersHelper` is documented for user or managed settings only, and is reported anyway) | move credential helpers to user or managed settings |
| SG410 | info | no `enabledMcpjsonServers` in repository settings (counted, not named) | approve servers yourself; `disabledMcpjsonServers` rejects one everywhere |

## SG5xx: git hygiene

| Id | Severity | Probe | Fix |
|---|---|---|---|
| SG501 | high | the root `.gitignore` ignores `.env` | add `.env` |
| SG502 | medium | it also ignores `.env.*`, `.env_*`, `.env-*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `/secrets/`, `/.secrets/`, `.htpasswd`, `.claude/settings.local.json`, `*.bak-*` | append the missing lines |
| SG503 | high | `git ls-files` lists no secret-named file (skipped outside a git repository) | rotate, then `git rm --cached` |
| SG504 | info | a gitleaks or betterleaks pre-commit hook is configured | optional |
| SG505 | medium | no setup backup (`*.bak-*` in the project root or `.claude/`) is left un-ignored; names are listed under `existing` | delete them; add `*.bak-*` |
| SG506 | medium | no `url` or `pushurl` in `.git/config`, and no `[url "..."]` rewrite rule, holds a user and password (`scheme://user:pass@host`); only remote names are reported | rotate it, `git remote set-url` without it, use a credential helper |

## SG6xx: organisation

| Id | Severity | Probe | Fix |
|---|---|---|---|
| SG601 | info | a managed settings file exists (MDM and server-managed are not visible) | `allowManagedModsOnly` via managed `pluginConfigs` |
| SG602 | high | under managed `allowManagedHooksOnly`, the plugin is force-enabled in managed `enabledPlugins` | add the force-enable |
| SG603 | info | managed `allowManagedPermissionRulesOnly` is set: only managed rules were counted | add rules to managed settings |

## What the audit opens

It opens only: settings files (managed, managed drop-ins, local, project, user), `.mcp.json`, the four
`CLAUDE.md` locations, the root `.gitignore`, pre-commit configs (`.pre-commit-config.yaml`,
`.husky/pre-commit`, `.git/hooks/pre-commit`, `lefthook.yml`) and the plugin's own `hooks/hooks.json`. Before
opening one it resolves the path; it refuses (and reports SG406) a file whose name or resolved target is a
secret path, whose target lies outside its expected folder (the project, `~/.claude`, the managed directory),
that has more than one hard link, or that is not a regular file. It opens the resolved path with `O_NOFOLLOW`
and checks that the opened file is the one it inspected. Secret files, key files, `secrets/` and the home
credential stores are tested for existence by name only. Secret names are matched case-insensitively (`.ENV`,
`Secrets/`, `Server.PEM` count), and on a case-insensitive filesystem a link's target is also checked under the
spelling the directory stores, so a differently spelled link cannot slip through. `.gitignore` coverage of
the secret files that exist is checked case-sensitively, as git does on Linux. A process that can rename directories inside the
project between the check and the open could still race it; such a process can already read the secret.

## What the audit cannot see

A plugin loaded with `--plugin-dir`, `--settings` files, MDM profiles, server-managed settings, whether a
Team or Enterprise login is in use, and nested `.gitignore` files. Each limit makes a check more likely to
report a finding that is in fact covered, never the reverse.

Sources: https://code.claude.com/docs/en/permissions (including "What runs before you trust a folder"),
https://code.claude.com/docs/en/sandboxing,
https://code.claude.com/docs/en/settings-reference, https://code.claude.com/docs/en/env-vars,
https://code.claude.com/docs/en/hooks, https://code.claude.com/docs/en/plugins/org,
https://code.claude.com/docs/en/plugins/mods/admin and https://code.claude.com/docs/en/managed-settings, as
downloaded on 2026-11-30 (Claude Code 2.1.332); SG014, SG305 and SG407 to SG410 against the pages downloaded on
2026-12-05 (Claude Code 2.1.337). docs/verified.md entries P4, O4, O5, O7, O8, B4, B15, B17, N1 to N4.
