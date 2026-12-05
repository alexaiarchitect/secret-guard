# Deploy for an organisation

For administrators who can deliver Claude Code managed settings. One managed policy force-enables the plugin, pins it
to a commit you reviewed, sets its options, and ships the deny rules and the sandbox, so every developer is covered
without a per-repository or per-person step, and nobody can turn the parts off from their own settings.

The design rule for this page: **the deny rules and the sandbox carry the guarantee; the plugin adds to it.**
`claude --safe-mode` starts Claude Code without the plugins people install themselves, while managed settings policy,
including deny rules and the sandbox, still applies. The documentation says the hooks of a plugin force-enabled in
managed settings stay on in safe mode from Claude Code 2.1.326 (not tested here), and `claude --bare` runs no
installed plugin's hooks. Anything that must hold has to be in those settings.

## 1. Choose how managed settings reach your developers

| Your developers sign in with | Use | Notes |
|---|---|---|
| a Claude for Teams or Claude for Enterprise account | **server-managed settings**: claude.ai, Organization settings > Claude Code > Managed settings (Owner or Primary Owner role) | the only managed source that reaches sessions in Anthropic-hosted cloud environments; fetched at startup and polled hourly |
| a Console API key, Amazon Bedrock, Google Cloud's Agent Platform (Vertex AI) or Microsoft Foundry | **endpoint-managed settings**: an MDM profile or a `managed-settings.json` file on each machine (or a self-hosted Claude apps gateway) | server-managed settings are bypassed when a third-party model provider is configured |
| a mix, with devices under MDM | endpoint-managed for laptops, plus server-managed for cloud sessions | endpoint-managed files can be protected from user changes at the OS level |

Endpoint-managed locations:

- macOS file: `/Library/Application Support/ClaudeCode/managed-settings.json`; macOS profile: the
  `com.anthropic.claudecode` managed preferences domain, same top-level keys.
- Linux and WSL: `/etc/claude-code/managed-settings.json`.
- Windows file: `C:\Program Files\ClaudeCode\managed-settings.json`; registry: the JSON as a `Settings` value under
  `HKLM\SOFTWARE\Policies\ClaudeCode`.
- Each file location also takes a `managed-settings.d/` drop-in directory beside it.

By default only one managed source applies on a machine: server-managed first, then MDM, then the file. If
server-managed settings deliver any policy key, the plugin keys in an MDM profile or file on that machine are ignored.
`managedSourcesBehavior: "merge"` applies every source instead.

## 2. Generate the policy, pinned to a commit

Review the secret-guard release you want (its `CHANGELOG.md`, `docs/limits.md` and the diff since your last pin),
take its full 40-character commit SHA, and generate the policy from a clone of the repository:

```bash
python3 skills/setup/scripts/setup.py --target managed \
  --ref 0123456789abcdef0123456789abcdef01234567 \
  --allow-domain api.github.com --allow-domain registry.npmjs.org \
  --env-var GITHUB_TOKEN:mask:api.github.com --env-var AWS_SECRET_ACCESS_KEY
```

The SHA above is a placeholder: use the one you reviewed. Setup prints the JSON and writes nothing; it never touches
system paths. The output is [templates/managed-settings.json](../templates/managed-settings.json) with your values
filled in. What each part does, with the documentation behind every key, is in
[templates/README.md](../templates/README.md). In short:

| Key | Purpose |
|---|---|
| `extraKnownMarketplaces.alexaiarchitect-secret-guard.source` with `ref` | registers the marketplace on every machine, pinned to your commit (a SHA needs Claude Code 2.1.324 or later) |
| `enabledPlugins."secret-guard@alexaiarchitect-secret-guard": true` | force-enables the plugin: it installs at the next session start, users cannot disable it, and its hooks are exempt from `allowManagedHooksOnly` |
| `permissions.deny`, `permissions.ask` | the deny and ask rules; managed rules cannot be overridden from any other scope |
| `sandbox` (`enabled`, `failIfUnavailable`, `allowUnsandboxedCommands: false`, `credentials`, `network`) | the strict sandbox, with credential files and variables denied or masked; a managed Boolean overrides any local value |
| `pluginConfigs."cc-plugin-sec-default@builtin".options.allowManagedModsOnly: true` | refuses users' own mods, so no mod can approve a call a hook blocked |
| `pluginConfigs."secret-guard@alexaiarchitect-secret-guard".options` | the plugin's options (`prompt_check`, `extra_blocked_paths`, `allowed_paths`) for everyone; users and repositories cannot override them |

Optional keys the template leaves out, to add if they fit your policy:

- `allowManagedHooksOnly: true`: only managed hooks and hooks of plugins force-enabled in managed `enabledPlugins` run.
  Keep the force-enable above, or secret-guard's hooks stop too (audit SG602). Matching is on the full
  `plugin@marketplace` id.
- `permissions.disableBypassPermissionsMode: "disable"`.
- `allowManagedPermissionRulesOnly: true`: only managed permission rules count. Every rule you need must then be in
  the managed file, because project rules are ignored (audit SG603).
- `sandbox.network.allowManagedDomainsOnly: true`.
- `env` with `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1"`, if you want the scrub everywhere (the audit accepts it in a
  settings `env`), and `CLAUDE_CODE_DISABLE_FILE_MENTIONS: "1"` if you want `@` file mentions off entirely.

## 3. Things that behave differently under managed delivery

- **Approval dialogs (server-managed only).** A server-managed `sandbox.credentials` block with `mask` entries, and
  `network.tlsTerminate`, need each user's approval in an interactive session; a `credentials` block with only `deny`
  entries does not. A rejected dialog makes Claude Code exit.
- **Native Windows.** The sandbox does not run there, so `failIfUnavailable: true` makes Claude Code exit at startup on
  those machines, and the hooks need Git Bash. Deliver a different policy to Windows hosts, or move them to WSL.
- **Cloud sessions** read only server-managed settings; an MDM profile or file does not reach them.
- **Existing marketplaces.** A managed marketplace entry replaces a user's entry with the same name; fields do not
  merge.

## 4. Update flow

1. Watch for a new release (the repository's releases page or `CHANGELOG.md`).
2. Review the diff between your pinned SHA and the new tag, and the release's `docs/limits.md` and
   `plugin-evals/LAST-RUN.md`.
3. Generate the policy again with the new `--ref`, or edit only the `ref` value.
4. Deliver it to a pilot group first (a separate file or profile, or an Enterprise group configuration), verify as
   below, then roll it out to everyone.

A commit SHA does not move, so the plugin version changes only when you change the `ref`. Claude Code's 2.1.331
changelog announces that marketplaces in managed `extraKnownMarketplaces` will auto-update by default in a release on
or after 2026-11-30; set `autoUpdate` on the entry explicitly if you want a fixed behaviour.

## Rollout checklist

- [ ] The release is reviewed and its full commit SHA is in `ref`.
- [ ] `--allow-domain` lists every host your developers' tools need; `--env-var` names the tokens they export.
- [ ] The delivery mechanism matches how your developers sign in (table in step 1).
- [ ] Windows hosts get a policy without `failIfUnavailable`, or are excluded.
- [ ] The policy is tested on one machine with `/status` and the audit before the pilot.
- [ ] The pilot group used it for a few days without blocked everyday commands (report false positives upstream).
- [ ] Developers know the habit: link them to `/secret-guard:guide`.
- [ ] Someone owns the update flow above and the `ref` pin.

## Verify

On a pilot machine:

1. Run `/status` in Claude Code and check that the managed source is listed. For a file or MDM policy, `/plugin`
   should list the marketplace and `secret-guard` as installed.
2. Run `/secret-guard:audit` in any repository. For a policy delivered as a file, the audit reads it: expected are
   SG001 to SG014, SG101, SG201 to SG206 PASSED with scope `(managed)`, SG601 PASSED ("managed settings present"),
   SG602 PASSED if you set `allowManagedHooksOnly`, and a summary of `0 high, 0 medium`, exit code 0. Information
   items such as SG504 may remain.
3. The audit cannot see MDM profiles or server-managed settings. With those, it reports the managed-scope checks as
   missing and SG601 as information; rely on `/status` there, or check a copy of the policy with
   `python3 skills/audit/scripts/audit.py <repo> --managed-dir <folder holding managed-settings.json>`.
4. Ask Claude to show `.env` in a test repository: the call must be denied. Then start `claude --safe-mode` and ask
   again: it must still be denied, by the managed deny rule (and, from Claude Code 2.1.326, possibly also by the
   force-enabled plugin's hook), which shows the guarantee does not depend on the plugin.

The template also sets `permissions.blockReadsOutsideWorkingDirectories: true`: Claude's file tools then refuse reads
outside the working directories for everyone, and developers add a folder with `/add-dir`. Remove the key before
deploying if that is too strict. `templates/README.md` lists further optional locks on where plugins, skills and
hooks may come from (`strictKnownMarketplaces`, `disableSideloadFlags`, `strictPluginOnlyCustomization`), each with
its side effect. Before Claude Code 2.1.260, a Team or Enterprise session with an old stored API key could start
without server-managed policy (CVE-2026-103012); endpoint-managed files and MDM were not affected.

Sources: https://code.claude.com/docs/en/managed-settings, https://code.claude.com/docs/en/server-managed-settings,
https://code.claude.com/docs/en/plugins/org, https://code.claude.com/docs/en/plugins/mods/admin,
https://code.claude.com/docs/en/sandboxing, https://code.claude.com/docs/en/cli-reference (`--safe-mode`),
https://code.claude.com/docs/en/changelog (2.1.331), https://code.claude.com/docs/en/debug-your-config, and
[verified.md](verified.md) entries O1, O3, O4, O5, O6, B6, B7, B15, N2, N5, N8.
