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
| `sandbox.credentials.files`, `sandbox.credentials.envVars` | Deny or mask credential files and variables inside the sandbox; there is no built-in list | https://code.claude.com/docs/en/settings-reference (`sandbox.credentials`) |
| `sandbox.network.allowedDomains`, `sandbox.network.tlsTerminate` | Network allowlist; TLS termination is experimental and required by `mask` | https://code.claude.com/docs/en/settings-reference (`sandbox.network.*`); https://code.claude.com/docs/en/sandboxing ("Mask credentials") |
| `pluginConfigs."cc-plugin-sec-default@builtin".options.allowManagedModsOnly` | Refuses users' own mods, so none can approve a call a hook blocked | https://code.claude.com/docs/en/plugins/mods/admin ("Stop user-installed mods from loading") |
| `pluginConfigs."secret-guard@alexaiarchitect-secret-guard".options` | Sets the plugin's options for everyone; a repository cannot override them | https://code.claude.com/docs/en/settings-reference (`pluginConfigs`, scope "User or managed") |

Deploy the file at `/Library/Application Support/ClaudeCode/managed-settings.json` (macOS),
`/etc/claude-code/managed-settings.json` (Linux and WSL) or `C:\Program Files\ClaudeCode\managed-settings.json`
(Windows), or through MDM or server-managed settings: https://code.claude.com/docs/en/managed-settings and
https://code.claude.com/docs/en/server-managed-settings. Server-managed delivery of `mask` or `tlsTerminate`
shows users an approval dialog. Check the result on one machine with `/status` before rolling out.

Optional additions not in the template: `permissions.disableBypassPermissionsMode: "disable"`,
`allowManagedHooksOnly: true` (keep the force-enable above, or the plugin's hooks stop),
`sandbox.network.allowManagedDomainsOnly: true`.

Sources: the Claude Code documentation pages linked above, as downloaded on 2026-11-30 for Claude Code 2.1.332,
and `docs/verified.md` in this repository.
