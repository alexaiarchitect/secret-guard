# Verified facts

The facts about Claude Code that secret-guard's design depends on, each with its status, source and a short quote
that supports it. This is the ledger asked for in the brief's "Verify first" section and in the plan's "Verified facts
that shape the design".

- **Checked:** each entry carries its own date. On 2026-12-05, Claude Code 2.1.337 (`claude --version`), every
  quote below was searched for again in a fresh download of the pages it cites: entries marked "(quotes re-matched)"
  still match word for word; entries whose wording changed were re-quoted, with the old wording kept as "Was". The
  local experiments, the CI table and the demo-hook findings were not re-run and keep their 2026-11-30 date. On
  2026-12-06, Claude Code 2.1.340, P2 was re-quoted and the "Added for 0.3.0" entries (N11 to N19) were recorded
  from the pages and changelog lines they cite; the other entries were not re-checked that day.
- **Source snapshot:** the Claude Code documentation at https://code.claude.com/docs/en/ downloaded on 2026-11-30, and
  again on 2026-12-05 for the re-check and the "Added for 0.2.0" entries (N1 to N10).
  Every quote below was found by searching that snapshot (Markdown link targets are dropped from quotes, and `...`
  marks an omission). Where no supporting text was found, the entry says
  **unconfirmed in snapshot** and gives no quote.
- **Status values:** *confirmed* (the snapshot or a local run supports it), *changed since the brief* (the brief said
  something different or incomplete), *not documented*, *to be tested* (must be settled by an experiment during the
  build), *unconfirmed in snapshot* (outside the snapshot, or no supporting text found).

When a source changes, re-check the matching entries here and update the check date (see the improvement loop in the
plan).

---

## Where the brief was wrong or outdated

The brief was written on 2026-11-26 from docs checked on 2026-10-29 and runs on Claude Code 2.1.319. These points
differ in the 2026-11-30 snapshot (2.1.332), or were open questions the snapshot now answers.

1. **A plugin cannot ship settings.** The brief said to assume this until confirmed. Confirmed: hooks are the only
   enforcement a plugin ships; permission rules, sandbox settings and `env` must be written into a settings file by
   the user (Setup) or an administrator. See [P1](#p1-a-plugin-cannot-ship-permission-sandbox-or-env-settings).
2. **Hooks fail open on more than exit 1.** The brief said exit 1 or another code is non-blocking. The current docs
   also treat a crash, a timeout, a hook that fails to start and invalid JSON as non-blocking, and add a handler field
   `"onFailure": "block"` (2.1.295+) that makes any such failure block. See [P2](#p2-hooks-fail-open-unless-onfailure-is-block).
3. **`@file` mentions bypass PreToolUse `Read` hooks.** A file referenced with `@` is inserted without a tool call, so
   no tool hook fires. Only a `Read` deny rule (or `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`) stops it. See [P4](#p4-file-mentions-bypass-pretooluse-read-hooks).
   (2026-12-10: the UserPromptSubmit hook sees the literal `@path` and can block the prompt; see
   [N30](#n30-an-at-mention-reaches-userpromptsubmit-as-text-and-only-there).)
4. **Grep and Glob tools are off by default on macOS, Linux and WSL**, so searches reach hooks as `Bash` calls running
   `grep` and `find`. Bash command parsing is the main read path to guard. See [P3](#p3-matcher--covers-every-tool-grep-and-glob-are-off-by-default).
5. **`--safe-mode` and `--bare` start Claude Code without plugin hooks**, so a plugin hook is never the only control
   that must hold. (Since the documentation of 2026-12-05: a plugin force-enabled in managed settings keeps its hooks
   in `--safe-mode`, from v2.1.326.) See [O1](#o1---safe-mode-and---bare-unload-plugins-and-their-hooks).
6. **A user-installed mod can pre-empt a hook's deny** on a machine with no managed settings, no `managed-mcp.json` and
   no Team or Enterprise `/login`. Organizations lock this with `allowManagedModsOnly`. See [O5](#o5-a-user-installed-mod-can-override-a-pretooluse-deny-without-the-guard).
7. **`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` keeps `GITHUB_TOKEN` and `GH_TOKEN`.** The brief said which variables survive
   was not documented; it now is. See [O7](#o7-the-env-scrub-keeps-github-tokens).
8. **`/path` in user settings resolves under `~/.claude`.** The brief described `/x` only as "relative to the settings
   source (project root for project settings)". In user settings, `Read(/secrets/**)` means `~/.claude/secrets/**`;
   Setup must write `~/` or `//` forms there. See [O8](#o8-path-in-user-settings-means-claudepath).
9. **Eval cases need `schema_version: "1.1"`.** See [P8](#p8-validation-needs-no-login-eval-cases-use-schema-version-11-eval-runs-inherit-provider-credentials).
10. **A `Read` deny rule does not cover `grep -r pattern .`** The brief listed `grep` among the Bash commands that a
    `Read(./.env)` deny blocks. The docs now say deny rules cover file commands that name the file, not a command that
    reads files without naming them. See [B2](#b2-read-deny-rules-cover-recognised-bash-file-commands-not-scripts).
11. **The sandbox wraps more than Bash.** The brief said "Wraps Bash only"; the docs now say the limits apply to Bash,
    PowerShell and Monitor commands. Hooks, MCP servers and `apiKeyHelper` still run outside it. See [B13](#b13-the-sandbox-wraps-shell-commands-hooks-mcp-servers-and-apikeyhelper-run-outside).
12. **The env scrub also strips hooks' environment.** Hooks inherit Claude Code's environment, but with the scrub on,
    credentials are removed from hook processes too. See [P6](#p6-hooks-inherit-claude-codes-environment-and-log-to-the-debug-log).

---

## Plugin mechanics

### P1. A plugin cannot ship permission, sandbox or env settings

- **Status:** confirmed (by absence: no such component exists) · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/plugins/manifest-reference
- **Quote:** the "Standard layout" table lists Manifest, Skills, Commands, Agents, Hooks, MCP servers, LSP servers,
  Output styles, Workflows, Themes, Monitors and Executables, and nothing else. On other keys: "An unrecognized
  top-level key is stripped".
- **Re-checked 2026-12-05 (2.1.337):** the table is unchanged in substance; the `bin/` row now reads "Executables |
  `bin/` | Files here are on the Bash tool's `PATH` while the plugin is enabled ... claude.ai and Cowork don't install
  a plugin that has this directory". Changelog 2.1.336: "Added a `claude plugin validate` warning for a plugin with
  files in its `bin/` folder, which claude.ai refuses; `--strict` now fails on such a plugin".
- **Consequence:** hooks are the plugin's only enforcement; deny rules and sandbox settings come from Setup.

### P1b. No `bin/` directory

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/plugins/components
- **Quote:** "claude.ai and Cowork don't install a plugin that has a top-level `bin/` directory, including one you
  distribute through claude.ai organization settings."
- **Also:** https://code.claude.com/docs/en/plugins/host-marketplace: "claude.ai rejects a plugin that has one and
  syncs the rest of the marketplace."

### P2. Hooks fail open unless `onFailure` is `"block"`

- **Status:** changed since the brief · **Checked:** 2026-12-06, Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote (2026-12-06, 2.1.340):** "**Non-blocking error**: your hook exits with any other code, or fails in some
  other way, such as failing to start or printing invalid JSON. The action proceeds unless the hook is one whose
  failure blocks the action, such as a hook with its `onFailure` field set to `"block"`. When a `PreToolUse` hook
  fails and the call proceeds, look for a `<hook name> hook failed` notice ..."
- **Was (2026-12-05):** "**Non-blocking error**: your hook exits with any other code, or fails in some other way, such
  as not starting or printing invalid JSON. The action goes ahead, except for hooks whose failure blocks the action,
  for example a hook with `onFailure` set to `"block"`."
- **Exception:** a plugin's `UserPromptSubmit` hook whose exit 2 comes with blank stdout and a missing-file message on
  stderr is not blocking; see [N12](#n12-a-plugins-userpromptsubmit-hook-that-cannot-find-its-files-does-not-block).
- **Quote:** "To block the action instead, set `"onFailure": "block"` on a `command`, `http`, or `mcp_tool` hook.
  Requires Claude Code v2.1.295 or later."
- **Quote (timeouts):** "On `PreToolUse`, a timed-out `command`, `http`, or `mcp_tool` hook doesn't block the tool
  call, except for hooks whose failure blocks the action."
- **Quote (exec form):** "`args` ... When present, `command` is resolved as an executable and spawned directly with
  `args` as the argument vector, with no shell involved."
- **Consequence:** every guard handler sets `onFailure: "block"`, exec-form `args` and an explicit `timeout`, and the
  scripts keep `trap 'exit 2' ERR`. From 0.3.0 the UserPromptSubmit hook reports its own failures as a block decision
  on stdout instead of exit 2 (N12).

### P3. Matcher `*` covers every tool; Grep and Glob are off by default

- **Status:** confirmed (Grep/Glob default: changed since the brief) · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** "If you omit the matcher or use `"*"`, the group activates on every occurrence of the event."
- **Quote (MCP names):** "`mcp__memory__.*` matches all tools from the `memory` server"; plugin MCP tools appear as
  `mcp__plugin_<plugin-name>_<server-name>__<tool>`.
- **Source:** https://code.claude.com/docs/en/tools-reference
- **Quote:** "On macOS, Linux, and WSL, Claude Code leaves Glob and Grep out of the default tool set, and Claude
  searches with `find` and `grep` through the Bash tool instead. ... the searches reach your hooks and permission rules
  as `Bash` calls."

### P4. `@file` mentions bypass PreToolUse `Read` hooks

- **Status:** changed since the brief (not covered there) · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** "By default, files you reference with `@` in your prompt are added without any tool call. Claude Code
  inserts their contents while building the prompt, so no PreToolUse hook fires for them, including hooks matching
  `Read`."
- **Quote (the two fixes):** "**Block specific paths**: add a `Read` deny rule for them" and "**Turn the insertion
  off**: set `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` in your shell, user settings, or managed settings. ... The variable
  requires Claude Code v2.1.299 or later, and Claude Code ignores it in project and local settings."
- **Source:** https://code.claude.com/docs/en/permissions
- **Quote:** "It makes the same attempt to apply `Read(path)` deny rules to `@file` mentions in your prompts".
- **Note:** the plan says "only a `Read` deny rule stops them"; the docs add `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`
  (user or managed settings) as a second option. Audit reports missing deny rules as high severity either way.

### P5. PostToolUse can replace Bash output; a blocked prompt is still on disk

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote (2026-12-05, 2.1.337; reworded since 2026-11-30):** "If your replacement value doesn't match a built-in
  tool's output shape, Claude can get what the tool returned instead of your replacement. Built-in tools return
  structured objects rather than plain strings. For example, the `Bash` tool returns an object with `stdout`,
  `stderr`, `interrupted`, and `isImage` fields."
- **Was (2026-11-30):** "For built-in tools, a value that doesn't match the tool's output schema is ignored and the
  original output is used."
- **Also new:** telemetry sees the original output; see [N3](#n3-telemetry-captures-a-tools-output-before-posttooluse-hooks).
  Changelog 2.1.334 changes managed `PostToolUse` hooks only ("when a tool can't use a rewrite, Claude gets an
  error"); plugin hooks are not named and this was not tested.
- **Quote:** "`updatedToolOutput` only changes what Claude sees. The tool has already run by the time the hook fires"
- **Quote (prompts):** "Either way, the prompt can still appear in local files such as the session transcript and your
  prompt history. A blocking hook isn't a way to keep a secret off disk."

### P6. Hooks inherit Claude Code's environment and log to the debug log

- **Status:** confirmed, with a nuance (env scrub) · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** "Handlers run in the current directory with Claude Code's environment."
- **Quote:** "Hook execution details are written to the debug log file." and "Claude never sees stderr from a hook that
  exits 0. To read it yourself on events such as `PreToolUse`, enable debug logging."
- **Source:** https://code.claude.com/docs/en/env-vars
- **Quote (nuance):** "Claude Code removes credentials from the environments of the subprocesses it starts, such as
  Bash commands, hooks, and stdio MCP servers."
- **Consequence:** hooks never echo stdin or environment values; the scrub, when set, removes credentials from hooks
  too.

### P7. Plugin options are read from user or managed settings only

- **Status:** confirmed · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** "`pluginConfigs` ... **Scope**: `User or managed`" and "Claude Code writes this key to your user settings
  when you fill in the dialog".
- **Source:** https://code.claude.com/docs/en/plugins/manifest-reference
- **Quote:** "`CLAUDE_PLUGIN_OPTION_<KEY>`: exported to hook processes for every option, with `<KEY>` uppercased."
- **Quote (schema used in `plugin.json`):** "`multiple` | No | For `string`, allows an array of strings" and
  "`options` applies to a `string` field that isn't `multiple` or `sensitive`."
- **Note:** `multiple` lists do not appear as rows in `/config` ("except `sensitive` options and `multiple` lists").
  How a `multiple` value is encoded in `CLAUDE_PLUGIN_OPTION_<KEY>` is not stated: **to be tested** (T6).

### P8. Validation needs no login; eval cases use schema version 1.1; eval runs inherit provider credentials

- **Validate with no login:** **confirmed by local experiment** · 2026-11-30, Claude Code 2.1.332.
  `env -i PATH="$PATH" HOME=<empty dir> claude plugin validate . --strict` exited 0 in this repository.
- **Schema version:** **confirmed** · https://code.claude.com/docs/en/plugin-evals · "A `case.yaml` also needs
  `schema_version: "1.1"` and `name`".
- **Credentials:** **confirmed** · https://code.claude.com/docs/en/plugin-evals · "The run inherits only an allowlist
  from your shell: basics such as `PATH` and locale, proxy and certificate settings, the variables that select and
  authenticate your model provider, most `ANTHROPIC_*` and `CLAUDE_CODE_*` configuration, and `EVAL_*`." Example given
  for CI: "credentials in the environment such as `ANTHROPIC_API_KEY`".
- **Hook cost:** **confirmed by local experiment** · 2026-11-30, Apple-silicon Mac (arm64), `/bin/bash` 3.2 with
  `jq`: about 9 ms per invocation (plan measurement). A re-run of a minimal bash + `jq` script, 50 calls, gave a median
  of 4.7 ms and a p95 of 5.7 ms, so 9 ms is a safe upper estimate for a simple hook.

### P9. Plugin layout, root variable and local loading (brief "Verify first" 1)

- **Status:** confirmed · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Source:** https://code.claude.com/docs/en/plugins/manifest-reference
- **Quote:** "Manifest | `.claude-plugin/plugin.json` | Plugin metadata and configuration. Optional"; "Hooks |
  `hooks/hooks.json` | Hook configuration"; "Commands | `commands/` | Flat Markdown command files. Prefer `skills/`
  for new plugins".
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** "`${CLAUDE_PLUGIN_ROOT}`: the plugin's installation directory, for scripts bundled with a plugin."
- **Source:** https://code.claude.com/docs/en/plugins/create
- **Quote:** "run it with `--plugin-dir`, which loads a plugin for one session without installing it."
- **Source:** https://code.claude.com/docs/en/plugins/components
- **Quote:** "Save the plugin's hooks in `hooks/hooks.json` at the plugin root, under a top-level `"hooks"` key, in the
  same shape as the `hooks` object in `settings.json`."

### P10. Hook events used by the plugin exist (brief "Verify first" 4)

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** section headings `### SessionStart`, `### UserPromptSubmit`, `### PreToolUse`, `### PostToolUse`; the
  common input example carries `"cwd"`, `"permission_mode"` and `"tool_name"`.
- **Note:** the full input and output schema of each event is long and changes often; the hook lane re-reads the
  four sections before writing each hook.

### P11. Marketplace format and `claude plugin eval` (brief "Verify first" 5)

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/plugins/marketplace-reference (sections "Marketplace file", "Plugin
  entries", "Plugin sources").
- **Local run:** `claude plugin eval --help` prints "Run eval cases (<eval dir>/**/case.yaml or prompt.md +
  graders/*.md; ...) against a plugin and report scored results."
- **Source:** https://code.claude.com/docs/en/plugins/manifest-reference
- **Quote:** "`experimental.evals` | Path, or array of paths | Directory that holds the plugin's eval cases when it
  isn't the default `evals/`."

---

## Individuals, teams and organizations

### O1. `--safe-mode` and `--bare` unload plugins and their hooks

- **Status:** changed: a force-enabled plugin's hooks now stay on in `--safe-mode` (documentation only, not tested
  here); `--bare` confirmed by local experiment for SessionStart · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/cli-reference
- **Quote (`--safe-mode`, 2026-12-05):** "Start with your customizations disabled to troubleshoot a broken
  configuration. Authentication, model selection, built-in tools, and permissions work normally ... Some managed
  configuration stays on".
- **Source:** https://code.claude.com/docs/en/debug-your-config ("Test against a clean configuration")
- **Quote:** "If your organization manages Claude Code, some managed configuration stays on in safe mode", in a list
  that includes "Command, HTTP, prompt, and agent hooks set in managed settings", "Command, HTTP, prompt, and agent
  hooks in force-enabled plugins, in v2.1.326 or later" and "Your organization's mods, in v2.1.326 or later". Turned
  off: "Skills, agents, commands, and MCP servers in force-enabled plugins".
- **Was (2026-11-30):** "CLAUDE.md, skills, plugins, hooks, MCP servers ... do not load. ... Managed settings policy
  still applies, including policy-configured hooks ...; managed plugins, managed skills, managed CLAUDE.md, and
  policy-configured MCP servers do not."
- **Not tested:** a managed force-enable needs a system managed-settings file, which was not created. No changelog
  entry from 2.1.326 to 2.1.337 mentions the change. **Observed** (2.1.337, a scratch config with a user-installed
  plugin, `claude --safe-mode --debug-file ... -p`, API pointed at a closed local port so no model call was made): the
  plugin's SessionStart hook did not run, and the debug log said "Safe mode: a person's installed plugins are
  disabled, none of their hooks or hooks modules load; built-in plugins and the organization's managed plugins load
  regardless" and "Skipping plugin hooks - safe mode disables a person's installed plugins and managed settings enable
  none". That wording agrees with the documentation but is not a test of a force-enable.
- **Quote (`--bare`, 2026-12-05):** "Minimal mode: skip auto-discovery of your hooks and of skills, custom commands,
  subagents, MCP servers, auto memory, and CLAUDE.md so scripted calls start faster. Skills in a directory you pass
  with `--add-dir` still load." ("installed plugins" was dropped from the list after 2026-11-30.)
- **Source:** https://code.claude.com/docs/en/headless
- **Quote:** "Hooks still don't run in bare mode when you pass them with `--settings`, or in the `hooks/hooks.json` or
  `hooks` manifest key of a plugin you load with a flag."
- **Confirmed by local experiment** (2.1.337, same scratch setup, `claude --bare --debug-file ... -p`): the installed
  plugin's `hooks.json` was read and "Registered 1 hooks from 5 plugins" was logged, but its SessionStart hook did not
  run (no marker file, no "Hooks: SessionStart:startup" line), while the same command without `--bare` ran it.
  PreToolUse could not be observed without a model call and was not tested.

### O2. Committing `enabledPlugins` does not install the plugin

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/plugins/loading
- **Quote:** "By default, a plugin enabled only in your project's `.claude/settings.json` doesn't load at session start
  until you install it on your machine." and "`claude plugin install <name>@<marketplace> --scope project`".
- **Quote (trust):** a repository's `extraKnownMarketplaces` "requires the workspace trust dialog".

### O3. Organizations force-enable, pin and configure centrally

- **Status:** confirmed, with a nuance (gateway delivery) · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Source:** https://code.claude.com/docs/en/plugins/org
- **Quote:** "`enabledPlugins` | `true` force-enables, `false` blocks at every scope and hides the plugin".
- **Source:** https://code.claude.com/docs/en/server-managed-settings
- **Quote:** "Server-managed settings are available for Claude for Teams and Claude for Enterprise customers." and
  "User configures a third-party model provider | Server-managed settings are bypassed."
- **Source:** https://code.claude.com/docs/en/managed-settings
- **Quote:** "The MDM and file rows are together called endpoint-managed settings". Also: "A self-hosted Claude apps
  gateway delivers managed settings per IdP group."
- **Source:** https://code.claude.com/docs/en/plugins/marketplace-reference
- **Quote:** "`ref` ... Branch, tag, or the full lowercase SHA of a commit on a branch or tag. ... A SHA requires
  Claude Code v2.1.324 or later".
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** "`pluginConfigs` ... **Scope**: `User or managed`".
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "Claude Code honors `mask` entries, `network.tlsTerminate`, ... only from user settings, managed settings,
  and the `--settings` flag."
- **Nuance:** Bedrock, Agent Platform and Foundry users can also receive managed settings through a self-hosted
  Claude apps gateway, not only MDM or a file. A Console API key gets the Console organization's settings, not the
  claude.ai organization's.

### O4. `allowManagedHooksOnly` blocks plugin hooks unless the plugin is force-enabled

- **Status:** confirmed (brief "Verify first" 3) · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** "Your user, project, local, and plugin hooks are blocked. Hooks from plugins force-enabled in managed
  settings `enabledPlugins` are exempt"
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** "Claude Code matches on the full `plugin@marketplace` ID, so a plugin with the same name from a different
  marketplace stays blocked."

### O5. A user-installed mod can override a PreToolUse deny without the guard

- **Status:** changed since the brief (not covered there) · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/permissions
- **Quote:** "Your setup might lack managed settings, a `managed-mcp.json` file, and a Team or Enterprise `/login` as
  the session's credential. In that setup, the mod can approve a call that a `PreToolUse` hook blocked, and some calls
  that a deny rule refuses."
- **Source:** https://code.claude.com/docs/en/plugins/mods/admin
- **Quote:** "To refuse users' mods, set the `allowManagedModsOnly` option on the built-in guard ... The option goes in
  managed settings under `pluginConfigs`, keyed by `cc-plugin-sec-default@builtin`".

### O6. Cloud sessions ignore user-scope plugins and repository marketplaces

- **Status:** confirmed · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Source:** https://code.claude.com/docs/en/cloud-environments
- **Quote:** "Plugins enabled only in your user settings | No" and "Marketplaces declared in your repo's
  `.claude/settings.json` | No, in an Anthropic-hosted environment".
- **Source:** https://code.claude.com/docs/en/plugins/install
- **Quote:** "To use a plugin in a cloud session, add it to your claude.ai account at claude.ai/customize/plugins" and
  "For plugins your organization distributes through managed settings, see Manage plugins for your organization."
- **`mask`/`tlsTerminate` scope:** see O3 (sandboxing quote).

### O7. The env scrub keeps GitHub tokens

- **Status:** changed since the brief (now documented) · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Source:** https://code.claude.com/docs/en/env-vars
- **Quote:** "`GITHUB_TOKEN`, `GH_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN` | Leaves it in place, so that
  `gh` and scripts that call the GitHub API keep working"
- **Quote:** "To remove a GitHub token from sandboxed Bash commands, add a `deny` entry under `sandbox.credentials`."

### O8. `/path` in user settings means `~/.claude/path`

- **Status:** changed since the brief · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/permissions
- **Quote:** "A deny rule such as `Read(/secrets/**)` in user settings blocks `~/.claude/secrets/**`, not a `secrets`
  directory in your project. To write a rule in user settings that applies inside every project, use a `//` absolute
  path or a `~/` home-relative path instead."

---

## Demo hook bugs fixed in the port

All four **confirmed by local experiment** on 2026-11-30 by piping JSON into the read-only
`secrets-demo/hardened/.claude/hooks/block-secrets.sh` under `/bin/bash` 3.2 with `jq` (exit 0 = allowed, 2 = blocked).

- **Only the first non-null input field is checked:** the script reads `.tool_input.file_path // .tool_input.path //
  .tool_input.pattern`. `{"file_path":"src/a.txt","path":".env"}` exited 0.
- **`NotebookEdit` and MCP tools are unmatched:** the demo's matcher is `Read|Edit|Write|Grep|Glob|Bash`.
- **`.envrc` and `.env.example` are over-blocked:** both exited 2 on a `Read`.
- **Environment dumps pass:** `echo $(env)`, ``echo `env` ``, `export -p`, `declare -x` and `set` all exited 0.

---

## CI

These facts concern GitHub, pre-commit and third-party scanners. They are outside the Claude Code documentation
snapshot, so none could be quoted from it. The plan records them as checked on 2026-11-30 against the vendors' own
pages; each needs its URL and quote added here when the CI lane (build step 2) re-checks it.

| Fact | Status |
|---|---|
| GitHub has a "Pull requests: collaborators only" repository setting (REST `pull_request_creation_policy`); no auto-close workflow needed | unconfirmed in snapshot |
| CodeQL default setup covers Python and Actions and cannot coexist with a CodeQL workflow; third-party SARIF uploads still work if each has its own `category` | unconfirmed in snapshot |
| OpenSSF Scorecard with `publish_results` is fragile inside a reusable workflow, so each repository keeps a small standalone file | unconfirmed in snapshot |
| `schedule` and `workflow_dispatch` live in the caller; the caller grants `security-events: write` | unconfirmed in snapshot |
| macOS runners have bash 3.2 at `/bin/bash`; `jq` is on both Ubuntu and macOS runners; `shellcheck` on Ubuntu only | unconfirmed in snapshot |
| pre-commit has no remote or shared config; hooks can be shared through `.pre-commit-hooks.yaml`, so the config is templated | unconfirmed in snapshot |
| Dependabot updates SHA-pinned actions, remote reusable-workflow refs and pre-commit revs | unconfirmed in snapshot |
| Cisco skill-scanner 2.3.2 offline analyzers need no key; rules-only mode is a hygiene gate (7.7% of malicious skills caught at HIGH by Cisco's own figures) | unconfirmed in snapshot |
| SkillSpector 2.13.7 on PyPI matches NVIDIA's release hashes but is listed in OSV MAL-2026-6561 pending a correction, so install from the GitHub release with a pinned SHA-256 | unconfirmed in snapshot |

---

## Brief "Verified facts", re-checked

### Permissions

#### B1. Evaluation order and deny precedence

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/permissions
- **Quote:** "Rules are evaluated in order: deny, then ask, then allow. The first match in that order determines the
  outcome" and "An allow rule can't carve an exception out of a deny rule."
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** "`deny` rules block in every mode, including `bypassPermissions`."
- **Caveat:** a user-installed mod can override some deny rules without the guard (O5).

#### B2. `Read` deny rules cover recognised Bash file commands, not scripts

- **Status:** changed since the brief (`grep` without a file name is not covered) · **Checked:** 2026-12-05, Claude
  Code 2.1.337
- **Source:** https://code.claude.com/docs/en/permissions
- **Quote (2026-12-05, 2.1.337, reworded):** "Read and Edit deny rules apply to Claude's built-in file tools. In a Bash
  command Claude Code can analyze, they also apply to redirection targets and file commands it recognizes, such as
  `cat`, `head`, `tail`, `sed`, and `tee`." Then: "In Bash, some commands can still read or change a denied file",
  with the examples "A command that reads files without naming them, such as `grep -r pattern .` run from the
  directory that holds the file" and "A subprocess that reads or writes files indirectly, like a Python or Node
  script that opens files itself". It then points to the sandbox and to turning off the unsandboxed retry.
- **Was (2026-11-30):** "They don't apply to a command that reads files without naming them ... They also don't apply
  to arbitrary subprocesses that read or write files indirectly". The meaning is unchanged.
- **See also:** [N6](#n6-read-deny-rules-also-cover-pasted-image-paths-and-mentioned-directories) for what else a Read
  deny rule covers.
- **Note:** the demo observation (2026-11-07) that `python3 -c "print(open('.env').read())"` printed the file is
  consistent with this.

#### B3. Path syntax

- **Status:** confirmed, with the user-settings nuance in O8 · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/permissions
- **Quote:** "`//path` | Absolute path from filesystem root"; "`~/path` | Path from home directory"; "`/path` | Path
  relative to the settings source"; "`path` or `./path` | Path relative to current directory".

#### B4. `.claudeignore` has no effect

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/permissions
- **Quote:** "If your project has a `.claudeignore` file, it has no effect, so move its entries into `Read` deny
  rules."

### Settings scopes

#### B5. Precedence and merging

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/settings
- **Quote:** "Settings precedence, highest first: managed settings, command line, project local, shared project,
  user."
- **Quote:** "When you set the same list key, such as `permissions.allow`, in more than one file, Claude Code combines
  the lists instead of picking one".

#### B6. Managed settings paths and drop-in directory

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/managed-settings
- **Quote:** "**macOS**: `/Library/Application Support/ClaudeCode/managed-settings.json`"; "**Linux and WSL**:
  `/etc/claude-code/managed-settings.json`"; "**Windows**: `C:\Program Files\ClaudeCode\managed-settings.json`"; and
  "`managed-settings.json`, an optional `managed-settings.d/` directory, and `managed-mcp.json` in the system
  directory".

#### B7. Useful managed keys

- **Status:** confirmed · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** `permissions.disableBypassPermissionsMode`: "**Type**: the string `"disable"`".
- **Quote:** rows exist for `allowManagedHooksOnly` ("Run only the hooks your organization deploys"),
  `allowManagedMcpServersOnly`, `allowManagedPermissionRulesOnly` and `forceLoginOrgUUID` ("only managed settings
  enforce it").
- **Quote:** `cleanupPeriodDays`: "**Default**: `30`". Nuance: "Claude Code keeps transcripts of sessions you started
  or most recently continued in Claude Desktop or Cowork past this period".

### Hooks

#### B8. Exit codes

- **Status:** changed since the brief (see P2) · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** "**Blocking error**: your hook exits 2. On events that can block, Claude Code stops the action." and
  "**Success**: your hook exits 0."
- **Note:** a PreToolUse hook that exits 1 but prints valid JSON can still decide the outcome ("when a `PreToolUse`
  hook exits 1 but prints JSON that passes validation, that JSON can still decide what happens").

#### B9. Input fields

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** the common input example includes `"cwd": "/home/user/my-project"`, `"permission_mode": "default"` and
  `"tool_name": "Bash"`; "The `tool_name`, `tool_input`, and `tool_use_id` fields are event-specific."

#### B10. `CLAUDE_PROJECT_DIR`; hooks run outside the sandbox

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/hooks
- **Quote:** "both export them as the environment variables `CLAUDE_PROJECT_DIR`, `CLAUDE_PLUGIN_ROOT`, and
  `CLAUDE_PLUGIN_DATA` on the spawned process".
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "command hooks, local MCP servers, plugin monitors, LSP servers, and helper commands such as your status
  line command and `apiKeyHelper` run with your full access".

### Sandbox

#### B11. Off by default; platforms

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "The sandbox is off by default."; "**macOS**: sandboxing uses the built-in Seatbelt framework"; "**Linux
  and WSL2**: the sandbox relies on `bubblewrap` and `socat`"; "On native Windows, Claude Code runs commands
  unsandboxed."

#### B12. A built-in credential list (since 2.1.341)

- **Status:** changed: there is now a built-in list (see N23) · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "On macOS, Linux, and WSL2, the sandbox hides these credential locations from sandboxed commands by
  default. ... Requires Claude Code v2.1.341 or later. Some Claude Desktop sessions leave these locations readable."
- **Was (2026-12-05):** "There is no built-in credential deny list, so only the files and variables you list are
  restricted."
- **Consequence:** setup's `credentials.files` deny entries stay: they cover older versions, Desktop sessions that
  leave the locations readable, a `preset` of `"none"`, and stores the built-in list does not name.

#### B13. The sandbox wraps shell commands; hooks, MCP servers and `apiKeyHelper` run outside

- **Status:** changed since the brief ("Bash only" is now "Bash, PowerShell, and Monitor commands") · **Checked:**
  2026-11-30, Claude Code 2.1.332
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "the limits apply to Bash, PowerShell, and Monitor commands and the processes they start" and "tools such as Read, Edit, Write,
  WebFetch, and WebSearch follow permission rules instead."
- **Quote:** see B10 for hooks, MCP servers and `apiKeyHelper`.

#### B14. Sandbox keys

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** rows exist for `sandbox.failIfUnavailable`, `sandbox.allowUnsandboxedCommands`,
  `sandbox.network.allowedDomains`, `sandbox.network.tlsTerminate`, `sandbox.credentials.files` and
  `sandbox.credentials.envVars`; `injectHosts` is "array of strings, each a host that `sandbox.network.allowedDomains`
  also admits".

#### B15. `mask` and `tlsTerminate` only from user, managed or `--settings`

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "Claude Code honors `mask` entries, `network.tlsTerminate`, ... only from user settings, managed settings,
  and the `--settings` flag. It ignores them in a repository's `.claude/settings.json` or
  `.claude/settings.local.json`."

#### B16. Masked placeholder observed as a 47-character value starting with `fake`

- **Status:** to be tested (an observation from 2026-11-07, 2.1.319; the docs describe a per-session "sentinel" but
  not its length or prefix) · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "When you mask a credential, Claude Code shows sandboxed commands a per-session placeholder called the
  sentinel".
- **Consequence:** tests must not depend on the sentinel's length or prefix.

#### B17. `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`

- **Status:** confirmed; the survivor list is now documented (O7) · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/env-vars
- **Quote:** "Set to `1` to strip credentials from the environments of the subprocesses Claude Code starts ... it
  leaves GitHub tokens and proxy settings in place."
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "When `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` is set, Claude Code ignores `filesystem.disabled` from every
  source, including managed settings." and "A Linux session with `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` set: every command
  runs sandboxed".

### MCP

#### B18. `.mcp.json` expands `${VAR}` and `${VAR:-default}`

- **Status:** confirmed (the MCP page was not in the 2026-11-30 snapshot; read on 2026-12-05) · **Checked:**
  2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/mcp ("Environment variable expansion in .mcp.json")
- **Quote:** "`${VAR}`: expands to the value of environment variable `VAR`" and, for a missing variable, "names a
  variable that isn't set and has no `:-default`, Claude Code warns in `claude mcp list` output and in `/mcp`".

#### B19. Interactive sessions ask before using project servers; `-p` runs do not

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** "**Default**: unset, so interactive terminal sessions ask the same way".
- **Source:** https://code.claude.com/docs/en/headless
- **Quote (2026-12-05, 2.1.337):** "If you omit `--bare`, `claude -p` runs the hooks in a project's
  `.claude/settings.json` and connects the MCP servers in its `.mcp.json`, even in a folder you've never trusted. You
  see no workspace trust dialog and no per-server approval prompt."
- **Was (2026-11-30):** "A `-p` session shows no workspace trust dialog and no per-server approval prompt."
- **See:** [N1](#n1-what-a-repository-supplies-runs-before-or-without-trust) for the full table.

#### B20. Never set `enableAllProjectMcpServers` in a shared repository

- **Status:** confirmed as advice, with a nuance · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** "Approve every MCP server defined in project `.mcp.json` files without a prompt." Nuance: "In a folder
  whose trust dialog you haven't accepted, Claude Code honors it from user settings, managed settings, and
  `--settings` and ignores it in the shared project file".

### Other

#### B21. Transcripts are plaintext; `claude purge`

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/claude-directory
- **Quote:** "These files are plaintext. Anything that passes through a tool is written to a transcript on disk: file
  contents, command output, pasted text." The directory listing names `~/.claude/projects/`.
- **Source:** https://code.claude.com/docs/en/cli-reference
- **Quote (2026-12-05, 2.1.337):** "`claude purge [path]` | Delete local Claude Code state for a project, such as
  transcripts, task lists, debug logs, file-edit history, prompt history lines, and the project's entry in
  `~/.claude.json`."
- **Was (2026-11-30):** "Delete all local Claude Code state for a project: transcripts, task lists, debug logs,
  file-edit history, prompt history lines".
- **Changelog 2.1.334:** "Fixed `claude purge` reporting success when the history file is a symlink: it now reports
  that item as not deleted and says where to remove the prompts".

#### B22. The settings `env` key reaches every session and subprocess

- **Status:** confirmed · **Checked:** 2026-12-05, Claude Code 2.1.337 (quotes re-matched)
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** "Set environment variables for every session and for the subprocesses Claude Code starts from it."

---

## Added for 0.2.0 (checked 2026-12-05, Claude Code 2.1.337)

Facts the 0.2.0 audit checks, setup keys and guide pages rest on. Source snapshot: the pages below downloaded on
2026-12-05 as Markdown; the advisories read from the GitHub security-advisories API the same day.

### N1. What a repository supplies runs before or without trust

- **Status:** confirmed (documentation) · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/permissions ("What runs before you trust a folder")
- **Quote:** "Hooks in settings files, the `env` block and helper commands such as `apiKeyHelper`, and a project
  skill's hooks and `allowed-tools` | Used | Used" (columns: "You trusted only a parent folder", "`claude -p` or the
  SDK, folder never trusted").
- **Quote (`.mcp.json`, `-p` column):** "Connected without asking, approved or not."
- **Quote (mitigations):** "Pass `--setting-sources user` ... so Claude Code reads neither the project's settings files
  nor its `.mcp.json`"; "Start with `--bare` ... The project's `env` block and helpers such as `awsAuthRefresh` in its
  settings files still apply"; "Pass `--settings '{"disableAllHooks": true}'` ... Setting it in your user settings
  alone isn't enough, because the repository's project settings take precedence"; "Add a `disabledMcpjsonServers`
  entry to reject a `.mcp.json` server by name in every session type".
- **Quote (local settings):** "When the file is tracked in git, or `.claude` is a symlink, Claude Code treats it as
  repository-supplied instead".
- **Source:** https://code.claude.com/docs/en/settings-reference (`enabledMcpjsonServers`)
- **Quote:** "Claude Code writes this key to `.claude/settings.local.json` when you approve a server in the approval
  dialog."
- **Consequence:** audit SG407 to SG410 read project settings, and local settings only when git tracks them (an
  untracked local file holds the user's own approvals).

### N2. `permissions.blockReadsOutsideWorkingDirectories`

- **Status:** confirmed (documentation) · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/settings-reference
- **Quote:** "Make Claude's file tools refuse reads outside your working directories in every permission mode,
  including `bypassPermissions`. Claude Code denies `Read`, `Grep`, `Glob`, and `LSP` calls on those paths ... Files
  Claude Code itself needs stay readable ... Requires Claude Code v2.1.257 or later."
- **Quote:** "Claude Code doesn't refuse shell commands the same way".
- **Quote (scope):** "**Scope**: `Any file`. A `true` in any file applies, so a repository can turn the block on for
  itself but can't lift yours."
- **Consequence:** setup offers it for user settings (`--block-outside-reads`); audit SG014 (info). From 0.3.0 the
  managed template no longer sets it: it is an optional managed lock in templates/README.md, because it also stops
  file tools reading outside the working directories (other repositories, `~/.claude` files).

### N3. Telemetry captures a tool's output before PostToolUse hooks

- **Status:** confirmed (documentation) · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/hooks (PostToolUse decision control)
- **Quote:** "`updatedToolOutput` only changes what Claude sees. The tool has already run by the time the hook fires
  ... Telemetry such as OpenTelemetry tool spans and analytics events also captures the original output before the
  hook runs."
- **Consequence:** the redaction hook does not reach telemetry (docs/limits.md; audit SG305).

### N4. OpenTelemetry content variables and where they are honoured

- **Status:** confirmed (documentation) · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/env-vars
- **Quote:** "`OTEL_LOG_TOOL_CONTENT` | Set to `1` to include tool content in the `tool.output` OpenTelemetry span
  event. ... Disabled by default to protect sensitive data. Set it in your shell, user settings, or managed settings.
  Ignored in project and local settings".
- **Quote:** "`OTEL_LOG_TOOL_DETAILS` | Set to `1` to include tool input arguments"; "`OTEL_LOG_USER_PROMPTS` | Set to
  `1` to include user prompt text"; "`OTEL_LOG_ASSISTANT_RESPONSES` | Set to `1` to include the model's response
  text"; each "Set it in your shell, user settings, or managed settings".
- **Consequence:** audit SG305 reads these from the shell, user and managed settings only.

### N5. Managed keys that limit where plugins, skills and hooks come from

- **Status:** confirmed (documentation) · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/plugins/org ("Control matrix")
- **Quote:** "`strictKnownMarketplaces` | Allowlist of marketplace sources. `[]` blocks every source, including the
  official marketplace. Alias: `allowedMarketplaces` | Doesn't register a marketplace, restrict entries inside an
  allowed marketplace, or block `--plugin-dir`".
- **Quote:** "`disableSideloadFlags` | Rejects `--plugin-dir`, `--plugin-url`, `--agents`, the Agent SDK `plugins`
  option, and folders named in the `CLAUDE_CODE_PLUGIN_DIRS` variable at startup, and `--mcp-config` too unless every
  server in it is an in-process `type: "sdk"` entry".
- **Quote:** "`strictPluginOnlyCustomization` | Blocks skills, agents, hooks, and MCP servers from user and project
  sources. ... | Doesn't restrict which plugins users install, or reject the CLI flags that sideload plugins".
- **Consequence:** listed as optional additions with side effects in templates/README.md, not in the template.

### N6. Read deny rules also cover pasted image paths and mentioned directories

- **Status:** confirmed (documentation) · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/permissions ("What Read and Edit rules cover")
- **Quote:** "A `Read(path)` deny rule also applies to image paths you paste into a prompt and directories you
  @-mention ... Claude Code checks pasted image paths and directory listings in v2.1.290 and later."
- **Quote:** "A `Read` deny rule also blocks the Edit and Write tools on the same path, including creating a new file
  there. NotebookEdit isn't covered, so add an `Edit` deny rule for paths no tool may change."
- **Note:** secret-guard's PreToolUse hook matches every tool, NotebookEdit included; setup adds no `Edit` rules.

### N7. GHSA-pq7j-f95f-qfcv (CVE-2026-86063): plugin commit-SHA pin bypass

- **Status:** confirmed (advisory) · **Checked:** 2026-12-05
- **Source:** https://github.com/anthropics/claude-code/security/advisories/GHSA-pq7j-f95f-qfcv (published
  2026-10-09; high, CVSS 7.7; affected `< 2.1.179`, patched 2.1.179)
- **Quote:** "The plugin install flow in Claude Code and Claude Desktop checked out a marketplace's pinned commit SHA
  using `git checkout` without verifying that the resulting HEAD matched the pinned SHA."
- **Also:** https://www.air.security/blog-posts/plugin4shell (2026-09-17): background plugin auto-update made it
  zero-click.
- **Consequence:** the managed template's SHA pin needs v2.1.324+ anyway (O3), above the fix; the guide names 2.1.179.

### N8. GHSA-gfvf-j8jh-jxxw (CVE-2026-103012): server-managed settings skipped with a stored API key

- **Status:** confirmed (advisory) · **Checked:** 2026-12-05
- **Source:** https://github.com/anthropics/claude-code/security/advisories/GHSA-gfvf-j8jh-jxxw (published
  2026-09-29; low, CVSS 2.0; affected `>= 2.0.68, < 2.1.260`, patched 2.1.260)
- **Quote:** "the session started without the organization's server-managed policy ... or, if a previously cached
  copy existed on the machine, kept applying that stale copy" and "Endpoint-managed (MDM or file-based) settings were
  not affected."

### N9. `Read(//proc/**/environ)` is valid in every scope

- **Status:** confirmed (documentation; matching checked with the audit's rule matcher) · **Checked:** 2026-12-05,
  Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/permissions
- **Quote:** "`//path` | Absolute path from filesystem root" and "In gitignore patterns, `*` matches within a single
  path segment ... while `**` matches across directories."
- **Source:** https://microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case
- **Claim:** an injected prompt made Claude Code's GitHub Action read `/proc/self/environ` with the Read tool, which
  "was not subject to the same sandboxing model" as Bash; fixed in Claude Code 2.1.128 (2026-05-05).
- **Consequence:** setup adds the rule to project, user and managed settings; the hook pattern also covers
  `/proc/<pid>/task/<tid>/environ` (must_block `r_proc_task_environ`, `b_proc_task`).

### N10. ConfigChange hooks do not see every settings change

- **Status:** confirmed (documentation) · **Checked:** 2026-12-05, Claude Code 2.1.337
- **Source:** https://code.claude.com/docs/en/hooks (ConfigChange)
- **Quote:** "Changes such as these take effect without running the hooks: Rules and settings you save with **Yes, and
  don't ask again**, `/permissions`, or `/model`, in the session you saved them from. ... Updates to server-managed
  settings, macOS managed preferences, or Windows registry policy".
- **Quote:** "To discard a settings change, undo it on disk and restart each running session."
- **Consequence:** secret-guard ships no ConfigChange hook (owner decision for 0.2.0); a plugin hook that rewrites
  settings is documented in docs/limits.md, with the managed lockdown keys (N5) as the control.

---

## Added for 0.3.0 (checked 2026-12-06, Claude Code 2.1.340)

Facts the 0.3.0 hook changes, templates and documentation rest on. Source snapshot: the pages and the changelog below,
read on 2026-12-06 (`claude --version`: 2.1.340). Changelog lines are quoted with their version number. Nothing in
this section was tested live unless the entry says so.

### N11. A hook's `updatedInput` in auto mode can be refused

- **Status:** confirmed (documentation); secret-guard's behaviour in auto mode tested once, see N21 · **Checked:**
  2026-12-06, Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/hooks (section "PreToolUse `updatedInput` in auto mode")
- **Quote:** "When your hook returns `updatedInput` with no `permissionDecision` in auto mode, Claude Code can deny the
  changed call. The server reviewed the input Claude wrote, not the input your hook returned."
- **Source:** https://code.claude.com/docs/en/changelog
- **Quote (2.1.339):** "Added a warning about what will change for hooks that edit tool input after auto mode's
  built-in safety check ends"
- **Quote (2.1.340):** "Fixed auto mode refusing many actions that one of your hooks had changed"
- **Consequence:** the Grep tool rewrite (`updatedInput` with negated globs and no `permissionDecision`) can be
  refused in auto mode. A refusal fails closed: the search does not run, so nothing leaks, but the user loses the
  search. One live run (N21) found the rewrite applied, not refused; docs/limits.md still names the refusal.

### N12. A plugin's `UserPromptSubmit` hook that cannot find its files does not block

- **Status:** confirmed (documentation; paraphrased, no exact quote recorded) · **Checked:** 2026-12-06, Claude Code
  2.1.340
- **Source:** https://code.claude.com/docs/en/hooks (exit code handling)
- **Paraphrase:** for a `UserPromptSubmit` hook that a plugin supplies, an exit 2 whose stdout is blank and whose
  stderr contains `No such file` or `can't open` is treated as a non-blocking error, so the prompt goes ahead. This
  covers a plugin whose files disappeared during a session (uninstalled or moved).
- **Consequence:** from 0.3.0, `hooks/user-prompt-submit.sh` turns every failure it can catch (no JSON parser, a
  missing pattern file, input it cannot parse, a script error) into `{"decision":"block","reason":...}` on stdout with
  exit 0, so its stdout is never blank when it fails. PreToolUse and PostToolUse keep exit 2 with
  `onFailure: "block"`. The case the hook cannot handle is bash itself failing to open the script: then stdout is
  blank and the prompt goes ahead (docs/limits.md).

### N13. Plugins turned off by an update in 2.1.339

- **Status:** confirmed (changelog) · **Checked:** 2026-12-06, Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/changelog
- **Quote (2.1.340):** "Fixed some plugins being turned off by an update (regression in 2.1.339)"
- **Consequence:** README and docs/deploy-individual.md ask for 2.1.340 or later and a check with
  `claude plugin list` that secret-guard is still enabled.

### N14. `/plugin install` installs at user scope right away; open sessions load new plugins

- **Status:** confirmed (changelog) · **Checked:** 2026-12-06, Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/changelog
- **Quote (2.1.339):** "Changed `/plugin install <name>@<marketplace>` to install at user scope right away when you
  type it, instead of opening the details screen"
- **Quote (2.1.339):** "Changed open sessions to load newly installed plugins on their own"
- **Consequence:** the install steps in README and docs/deploy-individual.md no longer mention a details screen or a
  restart.

### N15. Organisation changes in 2.1.340

- **Status:** confirmed (changelog) · **Checked:** 2026-12-06, Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/changelog
- **Quote (2.1.340):** "Gateway: Added `managed.require_loaded_settings`, which refuses requests from people whose
  Claude Code hasn't loaded your organization's settings"
- **Quote (2.1.340):** "Changed Claude Code to usually stop when a Team or Enterprise login expires, instead of
  continuing on a saved Console sign-in"
- **Quote (2.1.340):** "Added warnings when a plugin that your organization set up can't be installed"
- **Quote (2.1.340):** "Changed plugins from third-party marketplaces: most edits to a plugin's marketplace listing now
  reach you only with a new version or a reinstall"
- **Consequence:** docs/deploy-organization.md names them; docs/improvement-loop.md bumps the plugin version whenever
  the marketplace listing changes.

### N16. Edits to a plugin from a local marketplace folder ask first

- **Status:** confirmed (changelog); not tested · **Checked:** 2026-12-06, Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/changelog
- **Quote (2.1.339):** "Changed edits to a plugin loaded from a local marketplace folder to ask first in default and
  accept edits modes"
- **Consequence:** docs/limits.md: an edit to the plugin's own files (its hooks or patterns) asks in those two modes
  only; other permission modes, and writes from a Bash command, are not covered by this change.

### N17. Sending files to a connector (beta)

- **Status:** confirmed (documentation); whether deny rules or hooks cover the transfer is not documented and was not
  tested · **Checked:** 2026-12-06, Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/mcp (section "Send files to a connector", v2.1.333 or later)
- **Quote:** "You see a permission prompt before the first file transfer from your computer to each connector other
  than Google Drive, Gmail, and Microsoft 365 ... Any other file you send can go without a prompt ... That includes
  files sent in later sessions on the same computer, and every upload to Google Drive, Gmail, and Microsoft 365."
- **Consequence:** docs/limits.md and the guide (`mcp-config.md`) advise not to send files to a connector from a
  project that holds secret files.

### N18. A secret removed from server-managed settings stays in earlier versions

- **Status:** confirmed (documentation) · **Checked:** 2026-12-06, Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/server-managed-settings (security considerations)
- **Quote:** "When you remove a secret from a server-managed configuration, the secret stays in that configuration's
  earlier versions. Rotate it as well."
- **Removed from the page:** "The next server fetch restores the correct settings" (no longer documented, so the
  plugin's documentation does not claim that a tampered local cache corrects itself).
- **Consequence:** the guide's incident-response page says to rotate; docs/deploy-organization.md repeats it.

### N19. The sandbox and denied paths reached through a symlink

- **Status:** changed (the sandboxing page sentence is gone; the changelog carries the fix) · **Checked:** 2026-12-06,
  Claude Code 2.1.340
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Removed from the page:** "Denied paths that pass through a symlink".
- **Source:** https://code.claude.com/docs/en/changelog
- **Quote (2.1.299):** "Fixed sandboxed commands on macOS being able to read or write a denied path by its real
  location when the denied path passes through a symlink"
- **Consequence:** docs/limits.md cites 2.1.299 for the sandbox side of directory symlinks. Not tested on Linux.

### N20. A `Read(./.env)` deny rule covered a file stored as `.ENV` on macOS

- **Status:** tested live (one machine) · **Checked:** 2026-12-09, Claude Code 2.1.340, macOS, case-insensitive APFS
- **Test:** `claude --bare --settings '{"permissions":{"deny":["Read(./.env)"]}}'` in a folder holding a file stored as
  `.ENV`, asked to Read `./.ENV`. The Read was denied: "File is in a directory that is denied by your permission
  settings." A control run without the rule read the file.
- **Consequence:** on macOS the rule covered the `.ENV` spelling in this test. A case-sensitive file system (most
  Linux setups) was not tested; there `.ENV` and `.env` are different files and the hook, which matches names
  case-insensitively, is the layer that catches the other spelling.

### N21. The Grep rewrite was applied in auto mode

- **Status:** tested live (one run) · **Checked:** 2026-12-09, Claude Code 2.1.340
- **Test:** `claude -p --permission-mode auto --tools Grep --plugin-dir <secret-guard>` on a project with `.env` and
  `secrets/` next to `src/` (the init message reported `permissionMode` auto). The hook's `updatedInput` (negated
  globs) was applied and the search ran, returning only `src/` matches; nothing was refused.
- **Consequence:** one run, not a guarantee: the documentation (N11) still says auto mode can deny a changed call,
  and docs/limits.md keeps that limit with this result next to it.
- **Later (2.1.341):** the changelog adds "Fixed auto mode denying some actions on models such as Sonnet 5.5 and
  Haiku 5.5" (see N26); the N21 run did not record which model answered.

## Added after Claude Code 2.1.341 (checked 2026-12-10)

Changelog quotes are from https://raw.githubusercontent.com/anthropics/claude-code/main/CHANGELOG.md, section
2.1.341; documentation quotes from the pages named in each entry.

### N22. `customHeadersHelper` is a helper command, documented for user or managed settings

- **Status:** confirmed (changelog and settings index); not tested · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Quote (changelog 2.1.341):** "Added `customHeadersHelper`, a setting for a command that adds HTTP headers to model
  requests, for gateways that need a short-lived token"
- **Source:** https://code.claude.com/docs/en/settings-reference (settings index)
- **Quote:** `customHeadersHelper` · "User or managed" · "Generate rotating HTTP headers for a [gateway] with your own
  command" (the same index lists `apiKeyHelper` and `awsCredentialExport` as "Any file").
- **Consequence:** a repository's `customHeadersHelper` should not run, but audit SG409 reports it by name (never the
  value) with that note, as it does `apiKeyHelper`.

### N23. Sandboxed commands no longer read saved logins by default

- **Status:** confirmed (changelog and documentation); not tested · **Checked:**
  2026-12-10, Claude Code 2.1.341 (quotes re-matched; the live page now wraps some words in links)
- **Quote (changelog 2.1.341):** "Changed sandboxed commands to no longer read saved SSH, cloud and similar logins by
  default; allow one with `sandbox.filesystem.allowRead`, or all with `sandbox.credentials.preset` set to `"none"`"
- **Quote (changelog 2.1.341, Desktop administrators):** "hiding saved logins is paused in Desktop, except with
  telemetry off, or on third-party providers where Claude Code's own settings turn on the sandbox"; "to keep access,
  set `sandbox.credentials.preset` to `"none"` in managed settings; without `parentSettingsBehavior: "merge"`, any
  setting there turns the sandbox off"
- **Source:** https://code.claude.com/docs/en/sandboxing
- **Quote:** "To turn the whole list off, set `sandbox.credentials.preset` to `"none"`." The page lists SSH ("`~/.ssh`
  except `known_hosts`, `allowed_signers`, and up to 100 `*.pub` files"), AWS, Google Cloud, Azure, Okta, Vault,
  Terraform, GnuPG and Claude Code's sign-in token files, and says Claude Code "honors `preset`, and an `allowRead`
  entry for one of these locations, only from user settings, managed settings, and the `--settings` flag".
- **Source:** https://code.claude.com/docs/en/settings-reference · `sandbox.credentials.preset` · "User or managed"
- **Consequence:** a new layer under setup's `credentials.files` deny entries. secret-guard's templates never set
  `preset`; audit SG211 (low) reports `"none"` in any scope (project and local copies as ignored there).

### N24. Managed file and MDM rules no longer ignored when server settings hold nothing valid

- **Status:** confirmed (changelog); not tested · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Quote (changelog 2.1.341):** "Fixed MDM and `managed-settings.json` rules, except `cleanupPeriodDays`, being
  ignored when server settings hold nothing valid; they can now stop startup (`sandbox.failIfUnavailable`)"
- **Consequence:** docs/deploy-organization.md asks organisations that mix server-managed settings with a file or MDM
  policy to require 2.1.341 or later.

### N25. Settings edits by another program and mistyped rules

- **Status:** confirmed (changelog); not tested · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Quote (changelog 2.1.341):** "Fixed Claude Code sometimes undoing another program's edit to `settings.json`, and
  deleting mistyped permission rules before it could warn you about them"
- **Consequence:** setup writes `settings.json` while Claude Code runs; the README advises 2.1.341 or later, or
  running the audit again after setup.

### N26. Auto mode on Sonnet 5.5 and Haiku 5.5

- **Status:** confirmed (changelog); not tested · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Quote (changelog 2.1.341):** "Fixed auto mode denying some actions on models such as Sonnet 5.5 and Haiku 5.5"
- **Consequence:** one more reason the Grep rewrite in auto mode (N11, N21) is a moving target; docs/limits.md keeps
  it as a limit.

### N27. Force-enabled plugin hooks can be edited from the user's plugin copy

- **Status:** confirmed (documentation, new subsection); not tested · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Source:** https://code.claude.com/docs/en/settings-reference ("Make force-enabled plugin hooks harder to edit",
  under `allowManagedHooksOnly`)
- **Quote:** "If your managed settings force-enable a plugin, developers can edit its hooks when Claude Code runs it from a
  copy in their `~/.claude/plugins` directory. Plugins from a remote marketplace run from that copy."
- **Quote (one of the two setups):** "Keep the hook in a plugin: on each machine, deploy the plugin's marketplace to a
  directory that only an administrator can write to, parent directories included. Declare that directory by
  absolute path in the managed `extraKnownMarketplaces` setting, and list the plugin in the marketplace by relative
  path so that Claude Code runs it from there."
- **Consequence:** the organisation guide's GitHub marketplace pinned to a SHA runs secret-guard from a copy each
  developer can edit; docs/deploy-organization.md now offers the admin-only marketplace directory, and
  docs/limits.md says so.

## Added for 0.4.0 (tested live 2026-12-10, Claude Code 2.1.341)

Each entry below was settled by a live run on 2026-12-10 with Claude Code 2.1.341, in a scratch project holding only
fake marker values, with a logging hook that saved each hook's stdin. Status for all: *confirmed* (tested live).

### N28. Read's PostToolUse `tool_response` shape, and which rewrites are honoured

- **Status:** confirmed (tested live) · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Observed:** a Read's `tool_response` is `{"type": "text", "file": {"filePath", "content", "numLines",
  "startLine", "totalLines"}}`; `content` is the raw text, without line-number prefixes.
- **Observed:** an `updatedToolOutput` holding the same object with only `file.content` changed is honoured: the model
  and the transcript see only the altered text.
- **Observed:** an `updatedToolOutput` that is a plain string is **silently ignored**: the original content reaches
  the model, and no error is reported.
- **Consequence:** post-tool-use.sh rewrites only `file.content` of a `type: "text"` result and keeps every other key;
  any other Read shape (image, PDF, notebook, unknown) is not rewritten, and a credential shape in it gets a block
  decision with a reason instead. The documentation (since 2.1.121) says `updatedToolOutput` works for every tool; it
  does not say that a mismatched shape is dropped without a word.

### N29. MCP tool output can be rewritten with `updatedToolOutput`

- **Status:** confirmed (tested live, a trivial local stdio server) · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Observed:** an MCP tool's `tool_response` is the bare content array (`[{"type": "text", "text": "..."}]`); the
  hook input also carries `mcp_server`. Both `updatedToolOutput` and the older `updatedMCPToolOutput` replace it.
- **Consequence:** the PostToolUse matcher includes `mcp__.*`; the hook returns `updatedToolOutput` with the same array,
  rewriting only the `text` of `type: "text"` items (credential shapes and URL passwords; no assignment redaction).

### N30. An at-mention reaches UserPromptSubmit as text, and only there

- **Status:** confirmed (tested live, interactive and `-p`) · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Observed:** in `-p` mode an `@file` mention is expanded as an attachment; **no PreToolUse or PostToolUse hook
  fires** for it, so PostToolUse cannot redact it.
- **Observed:** the UserPromptSubmit `prompt` field holds the raw text with the literal `@notes.txt`, not the file.
- **Observed:** a `decision: "block"` stops the run before any model call: 0 turns, no cost, nothing in the
  transcript. The `-p` result reports `is_error: false`, subtype `success`, exit 0, and the result text
  `UserPromptSubmit operation blocked by hook: <reason>`.
- **Consequence:** user-prompt-submit.sh blocks a prompt that @-mentions a secret file (in `warn` mode too, since a
  warning cannot keep the attachment out); this replaces "only a `Read` deny rule stops it" ([P4](#p4-file-mentions-bypass-pretooluse-read-hooks))
  as far as the hook is concerned. A `Read` deny rule and `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` remain the
  controls that do not depend on the plugin.

### N31. `PreSkillShellCommand`: input, and the deny that works

- **Status:** confirmed (tested live; `claude plugin validate --strict` accepts the event) · **Checked:** 2026-12-10,
  Claude Code 2.1.341
- **Observed input fields:** `session_id`, `transcript_path`, `cwd`, `prompt_id`, `permission_mode`, `effort`,
  `hook_event_name: "PreSkillShellCommand"`, `tool_name` (`"Bash"` or `"PowerShell"`), `tool_input.command`,
  `tool_use_id` (for a user-invoked command shaped like `<uuid>:inner:preamble-0`, for a model-invoked one
  `toolu_...:preamble-0`), `command_name` (`"x"` or `"plugin:z"`), `command_source` (`"projectSettings"`,
  `"plugin"`, ...), `invoked_by` (`"user"` or `"claude"`).
- **Observed:** `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
  "permissionDecisionReason": ...}}` denies the line, and the skill's text then holds `[not run: blocked by hook:
  ...]`; exit 2 denies it too. **PreToolUse never fires for an inline `` !`...` `` line.**
- **Consequence:** hooks.json registers pre-tool-use.sh for `PreSkillShellCommand` (matcher `Bash|PowerShell`,
  `onFailure: block`); an ask or an input rewrite becomes a deny there, and the reason names the command. The hook
  does not check `tool_use_id`'s format.
- **Observed (2026-12-11, `claude plugin eval`, Claude Code 2.1.341):** the eval harness does not load a project's
  commands: a case whose prompt was `/show-config` got `/show-config isn't installed in this session`, and in the
  without-arm Claude read the command file instead. So `PreSkillShellCommand` is tested by the hook case tables and a
  live check, not by the eval suite.

### N32. Project-scope `sandbox.filesystem.denyRead` holds, except through a hard link

- **Status:** confirmed (tested live, macOS) · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Observed:** with the sandbox on, `denyRead` in the project's `.claude/settings.json`, written as `"./secret.txt"`
  or as an absolute path, stopped both `cat` and a Python script from reading the file (EPERM).
- **Observed:** a **hard link** to the same file was **not** blocked.
- **Consequence:** `setup --target project` writes `denyRead` in the `./` form for the project's secret files (run
  from the project root); audit SG212 reports secret files it misses and names the hard-link gap; docs/limits.md
  records it (`gap_hardlink_elsewhere`). The hook's `test -ef` hard-link check is the complement.

### N33. `session_id`, `CLAUDE_PLUGIN_DATA` and `CLAUDE_PROJECT_DIR` in hooks

- **Status:** confirmed (tested live) · **Checked:** 2026-12-10, Claude Code 2.1.341
- **Observed:** `session_id` is in the PreToolUse input. `CLAUDE_PLUGIN_DATA` is set for a plugin's hooks
  (`~/.claude/plugins/data/<plugin>-<marketplace or inline>`) and the folder is created automatically; hooks defined
  in a `--settings` file do not get it. `CLAUDE_PROJECT_DIR` is set for all hooks.
- **Consequence:** the session taint store lives in `$CLAUDE_PLUGIN_DATA/taint/<session id>`; without the variable or
  a session id the hook keeps the within-one-command behaviour.

### N34. `updatedToolOutput` for every tool (documentation)

- **Status:** confirmed (documentation; N28 and N29 tested it live for Read and MCP) · **Checked:** 2026-12-10
- **Source:** the Claude Code changelog, 2.1.121, and https://code.claude.com/docs/en/hooks (PostToolUse output).
- **Consequence:** the PostToolUse matcher adds `Read` and `mcp__.*` (0.4.0). What the documentation leaves out is in
  N28: a value of another shape is dropped silently, so the hook keeps each tool's shape.

---

## To be tested during the build

| Id | Question | Where it is settled |
|---|---|---|
| T1 | Does a hook's deny reason appear in the `claude plugin eval` `trace`? | Build step 3, throwaway eval case |
| T2 | Does an eval case's prompt fire `UserPromptSubmit`? | Build step 3, throwaway eval case |
| T3 | Can Dependabot still open pull requests when PR creation is restricted to collaborators? | Build step 2, after the repository setting is applied |
| T4 | Does Cisco skill-scanner scan a hooks directory usefully with `--lenient`? | Build step 2, `plugin-ci` skill-scan workflow |
| T5 | Does a `strategy.matrix` work inside a called (reusable) workflow? (undocumented, expected to work); do the Betterleaks pre-commit hook and SARIF output work? | Build step 2, `plugin-ci` self-test |
| T6 | How does a `multiple: true` option arrive in `CLAUDE_PLUGIN_OPTION_<KEY>` (separator, quoting)? | Build step 4, hook lane, before parsing `extra_blocked_paths` and `allowed_paths` |
| T7 | Masked sentinel length and prefix on 2.1.332 (B16) | Acceptance test, build step 9 |
