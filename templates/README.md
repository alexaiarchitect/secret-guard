# Settings templates

These JSON files are the canonical settings secret-guard recommends. They are generated from
`lib/secret_guard/catalogue.py` (a test fails if they drift); regenerate them with
`python3 lib/secret_guard/catalogue.py --write-templates`. The setup skill writes the same blocks with an
add-only merge, so prefer `skills/setup/scripts/setup.py` over copying by hand. Setup's preview prints only the
entries it adds plus key paths and counts for what a file already holds, never an existing value; it refuses a
settings file, `.gitignore` or `.claude` directory that is a symlink, and never writes through one.

A plugin cannot ship permission rules, sandbox settings or `env`; hooks are its only enforcement. These
settings are the part you, your team or your administrator put in place.

| File | For whom | Where it goes |
|---|---|---|
| `project-settings.json` | Teams and individuals, per repository | `<repo>/.claude/settings.json` (committed). Deny and ask rules only. |
| `user-settings.json` | Each person, once per machine | `~/.claude/settings.json`. Home-store deny rules (in `~/` form) and the strict sandbox. Add `credentials.envVars` and `network.allowedDomains` with `setup.py --target user --env-var ... --allow-domain ...`. |
| `managed-settings.json` | Organisation administrators | Managed settings: a file, an MDM profile, or server-managed settings. Never written by setup. |
| `team-repo-snippet.json` | Repository maintainers | Merge into `<repo>/.claude/settings.json` to offer the plugin. It does not install it: each clone runs `claude plugin install secret-guard@alexaiarchitect-secret-guard --scope project` once and trusts the folder. |

## Why each part sits where it does

- Sandbox `mask` entries and `network.tlsTerminate` are honoured only from user settings, managed settings and
  `--settings`; a repository's settings files cannot supply them. So the project template has no sandbox block,
  and masking lives in user or managed settings.
- In user settings a rule written `/path` means `~/.claude/path`. User-scope rules here use `~/`.
- Plugin options (`pluginConfigs`) are read from user or managed settings only.
- `Bash(env)` is denied as an exact command, not `Bash(env *)`: a trailing ` *` also matches the bare command,
  and deny rules match past leading assignments, so `Bash(env *)` would also deny `env FOO=bar npm test`.
- `Read(./.env.*)` also denies reads of `.env.example`. Deny rules cannot be carved out by allow rules, and
  adding a `!` negation could weaken a rule you wrote yourself, so setup does not add one.
- `~/.claude.json` and `~/.claude/.credentials.json` are not in the rules: they hold Claude Code's own account
  state and login, and the docs do not say whether denying them to Claude Code's tools or the sandbox would
  disturb Claude Code itself. The hooks still guard them.
- `Read(//run/secrets/**)` and `Read(//var/run/secrets/**)` cover where Docker and Kubernetes mount secrets;
  `//` is the absolute form, valid in every scope.
- `Read(//proc/**/environ)` covers a process's environment on Linux (`/proc/self/environ`, `/proc/<pid>/environ`).
  Claude Code refuses those reads itself since 2.1.128 and the hook blocks them, but a deny rule still holds where
  hooks do not load (`--bare`).
- Top-level `secrets/` and `.secrets/` only: a source folder named `secrets` deeper in the tree is ordinary code.
- `*.bak-*` is in the `.gitignore` lines because setup's backups hold a full copy of the earlier settings file,
  `env` values included.
- Denying `~/.npmrc`, `~/.docker/config.json`, `~/.kube`, `~/.gnupg`, `~/.config/gh/hosts.yml` and the cloud
  stores inside the sandbox also stops tools
  in sandboxed commands from logging in with them. Mask the token (`--env-var NPM_TOKEN:mask:registry.npmjs.org`)
  or run that tool outside Claude Code.

## The managed template, key by key

Replace `REPLACE_WITH_40_CHAR_LOWERCASE_COMMIT_SHA` with the full commit SHA you reviewed, or run
`setup.py --target managed --ref <sha>`. Add `--allow-domain` for your hosts and `--env-var` for the variable
names your developers export.

| Key | What it does | Documentation |
|---|---|---|
| `extraKnownMarketplaces.alexaiarchitect-secret-guard.source` (`source: github`, `repo`) | Registers the marketplace on every machine | https://code.claude.com/docs/en/plugins/org ("Require a marketplace and its plugins"); https://code.claude.com/docs/en/settings-reference (`extraKnownMarketplaces`) |
| `...source.ref` | Pins the marketplace to a reviewed commit; a SHA needs Claude Code v2.1.324 or later | https://code.claude.com/docs/en/plugins/marketplace-reference ("Source objects in settings", `ref`) |
| `enabledPlugins."secret-guard@alexaiarchitect-secret-guard": true` | Force-enables the plugin; also what exempts its hooks from `allowManagedHooksOnly` | https://code.claude.com/docs/en/plugins/org; https://code.claude.com/docs/en/settings-reference ("What runs under `allowManagedHooksOnly`") |
| `permissions.deny`, `permissions.ask` | The rules; managed rules cannot be overridden by any other scope | https://code.claude.com/docs/en/permissions; https://code.claude.com/docs/en/managed-settings ("Deploy a managed settings file") |
| `sandbox.enabled`, `failIfUnavailable`, `allowUnsandboxedCommands` | Strict sandbox; a managed `false` for `allowUnsandboxedCommands` makes it admin-required | https://code.claude.com/docs/en/sandboxing ("Enforce sandboxing with managed settings") |
| `sandbox.credentials.files`, `sandbox.credentials.envVars` | Deny or mask credential files and variables inside the sandbox; Claude Code 2.1.341 also hides common credential locations by default (`sandbox.credentials.preset`), but setup's entries cover older versions, Desktop sessions that leave them readable, and stores the built-in list does not name | https://code.claude.com/docs/en/settings-reference (`sandbox.credentials`) |
| `sandbox.network.allowedDomains`, `sandbox.network.tlsTerminate` | Network allowlist; TLS termination is experimental and required by `mask` | https://code.claude.com/docs/en/settings-reference (`sandbox.network.*`); https://code.claude.com/docs/en/sandboxing ("Mask credentials") |
| `pluginConfigs."cc-plugin-sec-default@builtin".options.allowManagedModsOnly` | Refuses users' own mods, so none can approve a call a hook blocked | https://code.claude.com/docs/en/plugins/mods/admin ("Stop user-installed mods from loading") |
| `pluginConfigs."secret-guard@alexaiarchitect-secret-guard".options` | Sets the plugin's options for everyone; a repository cannot override them | https://code.claude.com/docs/en/settings-reference (`pluginConfigs`, scope "User or managed") |

Deploy the file at `/Library/Application Support/ClaudeCode/managed-settings.json` (macOS),
`/etc/claude-code/managed-settings.json` (Linux and WSL) or `C:\Program Files\ClaudeCode\managed-settings.json`
(Windows), or through MDM or server-managed settings: https://code.claude.com/docs/en/managed-settings and
https://code.claude.com/docs/en/server-managed-settings. Server-managed delivery of `mask` or `tlsTerminate`
shows users an approval dialog. Check the result on one machine with `/status` before rolling out.

Optional additions not in the template, each with its side effect:

| Key | What it does | Side effect |
|---|---|---|
| `permissions.disableBypassPermissionsMode: "disable"` | removes bypass mode | nobody can use `--dangerously-skip-permissions` |
| `permissions.blockReadsOutsideWorkingDirectories: true` (`setup.py --target managed --block-outside-reads` adds it) | Claude's file tools (Read, Grep, Glob, LSP) refuse reads outside the working directories in every permission mode; Claude Code's own files stay readable; shell commands are not covered (the sandbox is). Needs v2.1.257+. Docs: https://code.claude.com/docs/en/settings-reference (`permissions.blockReadsOutsideWorkingDirectories`, scope "Any file") | every developer's file tools stop reading anything outside the folders they opened, such as a sibling repository or `~/Downloads`, until they add it with `/add-dir`; a `true` in managed settings cannot be lifted by any other scope |
| `allowManagedHooksOnly: true` | only managed hooks and force-enabled plugins' hooks run | keep the force-enable above, or secret-guard's hooks stop; every user, project and other plugin hook stops |
| `sandbox.network.allowManagedDomainsOnly: true` | only the managed domain list counts | developers cannot add hosts for their own tools |
| `strictKnownMarketplaces` (alias `allowedMarketplaces`) or `blockedMarketplaces` | plugins may come only from the listed marketplace sources, or never from the blocked ones | an allowlist must name this marketplace's source too; `[]` blocks every source, the official one included; it does not cover `--plugin-dir` or entries inside an allowed marketplace |
| `disableSideloadFlags` (managed only) | rejects `--plugin-dir`, `--plugin-url`, `--agents`, folders in `CLAUDE_CODE_PLUGIN_DIRS`, and `--mcp-config` unless every server in it is an in-process SDK entry | developers cannot load a plugin, agent or MCP config for one run, this plugin's checkout included, without a change to policy |
| `strictPluginOnlyCustomization` | blocks skills, agents, hooks and MCP servers from user and project sources (`true`, or a list such as `["hooks"]`) | a repository's own `.claude/settings.json` hooks and skills, and each developer's own `~/.claude` ones, stop loading, including ones the team relies on; customisation must ship as plugins. It does not restrict which plugins are installed |

Third-party plugins and skills are code: since 2.1.337 `/plugin install <git address>` installs one from any git
address and loads it at once, and in 2026 real malware was published as "improved" copies of popular skills
(AIR Security, "TrojanPony", 2026-11-26). The marketplace locks above are the managed answer (the docs do not
yet say how the new git-address form meets `strictKnownMarketplaces`; check it with `/status` and a test install
before relying on it); the guide's `untrusted-repos.md` covers the rest. Sources: https://code.claude.com/docs/en/plugins/org ("Restrict what users
can install", "Plan for what managed settings can't enforce") and https://code.claude.com/docs/en/plugins/security.

Sources: the Claude Code documentation pages linked above, as downloaded on 2026-11-30 for Claude Code 2.1.332
(the 0.2.0 additions on 2026-12-05 for 2.1.337), and `docs/verified.md` in this repository.
