# Deploy for a team sharing a repository

For a team without managed settings: the repository carries the deny rules and declares the plugin; each member
installs the plugin once per clone and sets up their own sandbox. If your organisation can deploy managed settings,
[deploy-organization.md](deploy-organization.md) covers everyone at once and needs no per-clone step.

## What travels through the repository, and what does not

| Piece | Committed in the repository? | Why |
|---|---|---|
| `Read` deny rules, env-dump, `curl`/`wget` deny rules, `git push`/`WebFetch` ask rules | yes, `.claude/settings.json` | project settings apply to everyone who opens the repository |
| `.gitignore` lines for secret files | yes | |
| the marketplace declaration and `enabledPlugins` entry | yes, `.claude/settings.json` | offers the plugin; does **not** install it |
| the plugin itself | no: each member runs the install command once per clone | committing `enabledPlugins` does not install a plugin |
| the sandbox, credential `mask` entries, `network.tlsTerminate` | no: each member's `~/.claude/settings.json` | Claude Code ignores `mask` and `tlsTerminate` in project settings |
| plugin options (`prompt_check`, path lists) | no: each member's user settings | `pluginConfigs` is read from user and managed settings only |
| `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` | no: each member's shell profile | an environment variable |

## 1. A maintainer prepares the repository

1. Install the plugin for yourself (see [deploy-individual.md](deploy-individual.md), step 1).
2. Run `/secret-guard:setup` with `--target project` in the repository. Review the preview of the entries it would add, and apply it. It adds the deny
   and ask rules to `.claude/settings.json` and the secret patterns to `.gitignore`. Setup only adds: rules already in
   the file stay.
3. Merge the keys of [templates/team-repo-snippet.json](../templates/team-repo-snippet.json) into the same
   `.claude/settings.json`:

   ```json
   {
     "extraKnownMarketplaces": {
       "alexaiarchitect-secret-guard": {
         "source": { "source": "github", "repo": "alexaiarchitect/secret-guard" }
       }
     },
     "enabledPlugins": {
       "secret-guard@alexaiarchitect-secret-guard": true
     }
   }
   ```

   Setup does not write these keys; add them by hand so the plugin declaration is a deliberate, reviewed change.
4. Commit `.claude/settings.json` and `.gitignore`, and add the member steps below to the repository's README or
   contributing guide.

## 2. Each member, once per clone

1. Open Claude Code in the clone and accept the workspace trust dialog. The repository's `extraKnownMarketplaces`
   entry is honoured only in a trusted folder.
2. Install the plugin for this project:

   ```bash
   claude plugin install secret-guard@alexaiarchitect-secret-guard --scope project
   ```

   Until this runs, the `/plugin` Errors tab can show the plugin as enabled in project settings but not installed
   here, and the audit reports SG111.
3. Run `/secret-guard:setup` with `--target user`, naming (never pasting) the tokens you export, as in
   [deploy-individual.md](deploy-individual.md), step 3. This adds your sandbox and credential entries.
4. Add `export CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` to your shell profile.

If a member already installed the plugin at user scope, step 2 is not needed for them: a user-scope install loads in
every project.

## Cloud sessions

Sessions in Anthropic-hosted cloud environments do not load plugins that are enabled only in user settings, and do not
honour marketplaces declared in a repository's `.claude/settings.json`. The repository's permission rules still apply
in a cloud session with one repository (they are part of the clone; a cloud thread in a claude.ai project starts
without them), but the plugin's hooks do not, unless the plugin reaches the session another way: added to the
member's claude.ai account, or delivered through server-managed settings by the organisation.

## Keeping the rules from being weakened

- The PreToolUse hook asks before Claude edits `.claude/settings.json`, `.claude/settings.local.json` or managed
  settings. Approve only edits that remove no deny rule, sandbox entry or hook.
- Review changes to `.claude/settings.json` in pull requests like code: add the file to `CODEOWNERS` if you use it.
- `.claude/settings.local.json` is per-person and gitignored; deny rules from every scope combine, so a local file
  cannot remove a committed deny rule, but it can add allow rules for other commands.

## Verify

In a fresh clone, after the member steps, run `/secret-guard:audit`. Expected:

- SG001 to SG013 PASSED with scope `(project)`, and SG109 PASSED (the marketplace is declared);
- SG101 PASSED: `(project)` after the per-clone install, or `(user)` for a member with a user-scope install;
- SG201 to SG206 and SG301 PASSED for a member who completed steps 3 and 4. Before that, they appear as `[user]` and
  `[machine]` findings: they are per person by design;
- information only: SG111 (enabled only in project settings, so each clone must install), SG504, SG601, SG014, and
  SG407 or SG410 when the repository's settings define hooks or approve MCP servers (expected when the team wrote
  them);
- summary `0 high, 0 medium`, exit code 0.

A maintainer can check the repository part alone with an empty home directory, which shows the project-level checks
passing and the per-person ones failing:

```bash
python3 skills/audit/scripts/audit.py ~/work/team-repo --home "$(mktemp -d)"
```

Sources: https://code.claude.com/docs/en/plugins/org ("Require plugins per repository"),
https://code.claude.com/docs/en/plugins/loading, https://code.claude.com/docs/en/cloud-environments,
https://code.claude.com/docs/en/sandboxing, https://code.claude.com/docs/en/settings-reference (`pluginConfigs`),
https://code.claude.com/docs/en/settings (scopes and merging), and [verified.md](verified.md) entries O2, O6, P7, B5,
B15.
