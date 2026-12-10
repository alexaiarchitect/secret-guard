# Deploy for yourself

For one developer on one machine: the plugin at user scope (it then loads in every project), deny rules in each
project you work in, and a sandbox in your own user settings. About ten minutes the first time, one command per new
project afterwards.

What you end up with:

| Piece | Where | Written by |
|---|---|---|
| the hooks and the three skills | the plugin, installed at user scope | `/plugin install` |
| `Read` deny rules for `.env`, keys, `secrets/`; deny rules for env dumps, `curl`, `wget`; ask rules for `git push` and `WebFetch` | `<project>/.claude/settings.json` | setup `--target project` |
| deny rules for home credential stores (`~/.aws`, `~/.ssh`, ...), the strict sandbox, credential `deny`/`mask` entries, the network allowlist | `~/.claude/settings.json` | setup `--target user` |
| `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` | your shell profile | you (setup prints the line) |

## 1. Install the plugin

In Claude Code:

```text
/plugin marketplace add alexaiarchitect/secret-guard
/plugin install secret-guard@alexaiarchitect-secret-guard
```

From Claude Code 2.1.339, `/plugin install` installs at user scope as soon as you type it, without opening the
details screen, and sessions that are already open load the plugin on their own; no restart is needed. From a shell,
the same: `claude plugin install secret-guard@alexaiarchitect-secret-guard` (user scope is the default;
`--scope user` says so explicitly). Requires Claude Code 2.1.323 or later, `bash`, and `jq` or `python3`.

Use Claude Code 2.1.340 or later. An update to 2.1.339 turned some plugins off (fixed in 2.1.340), so after any
Claude Code update check that the plugin is still enabled:

```bash
claude plugin list    # secret-guard@alexaiarchitect-secret-guard should be listed as enabled
```

## 2. Audit a project

Open Claude Code in the project and run `/secret-guard:audit`. On a project with no settings you will see findings
such as SG001 (`.env` not denied), SG002 (`@file` mentions not covered), SG201 (no sandbox) and SG301 (no env scrub).
Each finding names the scope that would fix it: `[project]` or `[user]`.

## 3. Set up the project and your user settings

Run `/secret-guard:setup` and ask for both targets. The skill runs the setup script in dry-run mode, shows the preview
for each file, asks before writing, and reports the backup path of every file it changes.

- `--target project` adds the deny and ask rules to `.claude/settings.json` and the secret file patterns to
  `.gitignore`. Commit both: the rules then protect anyone who opens the repository with Claude Code.
- `--target user` adds the home credential-store deny rules (in `~/` form: in user settings a rule written `/path`
  would mean `~/.claude/path`) and the sandbox to `~/.claude/settings.json`. Tell the skill the **names** of the
  tokens you export, and for each whether to deny it (removed from sandboxed commands) or mask it (sandboxed
  commands see a placeholder; the sandbox proxy substitutes the real value only for the hosts you name). For example
  `--env-var GITHUB_TOKEN:mask:api.github.com --env-var AWS_SECRET_ACCESS_KEY`. Add `--allow-domain` for each host
  your tools must reach.

Things to know before you apply `--target user`:

- `mask` needs `sandbox.network.tlsTerminate`, which Claude Code marks experimental; setup adds it next to a mask
  entry.
- Denying `~/.aws`, `~/.npmrc`, `~/.docker/config.json` or `~/.kube` inside the sandbox also stops tools in sandboxed
  commands from logging in with them. Mask the token instead, or run that tool yourself outside Claude Code.
- The sandbox needs macOS, or Linux and WSL2 with `bubblewrap` and `socat`. `failIfUnavailable: true` makes Claude Code
  refuse to start without it rather than run unsandboxed.
- If `~/.claude/settings.json` is a symlink (for example into a dotfiles repository), setup refuses to write it unless
  you add `--follow-symlink` (user target only). With the flag it writes the file the link points to and keeps the
  link, but only when that file is a regular file you own with a single hard link, writable only by you, not a secret
  path, in a folder only you can write to, and only if the link still resolves to the same file right before the
  write. Only that final link is followed: a linked `~/.claude` folder is still refused. Setup prints
  `following symlink <link> -> <real>`.

From a clone of this repository you can run the same script directly:

```bash
python3 skills/setup/scripts/setup.py ~/work/my-repo --target project            # dry run: prints the entries it would add
python3 skills/setup/scripts/setup.py ~/work/my-repo --target project --apply    # writes, after a backup
python3 skills/setup/scripts/setup.py ~/work/my-repo --target user --env-var GITHUB_TOKEN:mask:api.github.com
```

## 4. Add the profile line

Setup prints, and never writes, this line. Add it to `~/.zshrc`, `~/.bashrc` or your shell's equivalent, then open a
new terminal:

```bash
export CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1
```

It strips credentials from the environment of every Bash command, hook and stdio MCP server Claude Code starts. It
leaves `GITHUB_TOKEN` and `GH_TOKEN` in place so `gh` keeps working; list those with `--env-var` if you want them
hidden from sandboxed commands (audit SG302).

## 5. Choose the plugin options (optional)

Defaults suit most people. To change them, edit `~/.claude/settings.json` (options are read from user and managed
settings only):

```json
{
  "pluginConfigs": {
    "secret-guard@alexaiarchitect-secret-guard": {
      "options": {
        "prompt_check": "warn",
        "extra_blocked_paths": ["config/credentials.yml"],
        "allowed_paths": ["tests/fixtures/fake.env"]
      }
    }
  }
}
```

`prompt_check` is `block` (default), `warn` or `off`. The README's Configuration section lists the other ways to set
options.

## 6. Learn the habit

Run `/secret-guard:guide` once and pick the topic that matches how you hold tokens today: the macOS Keychain or Linux
`secret-tool` wrapper, a cloud SSO login, or `op run`/`doppler run`. From then on, give Claude names ("the token is in
the keychain under `gh-token`"), never values.

## Each new project

Run `/secret-guard:setup` with `--target project` in it. Your user settings and the plugin already cover the rest.

## Verify

Run `/secret-guard:audit` in the project (or `python3 skills/audit/scripts/audit.py ~/work/my-repo` from a clone).
Expected:

- the summary line reads `0 high, 0 medium` and the exit code is 0;
- SG001 to SG013, SG101, SG105, SG201 to SG212, SG301, SG406, SG501, SG502, SG505 and SG506 are under PASSED, SG101
  with scope `(user)`;
- what may remain is information only: SG306 (`@file` mentions are on; secret-guard blocks mentions of secret
  files, and setup's `--disable-file-mentions` turns them off), SG302 (the scrub keeps GitHub tokens, unless you listed them), SG504 (no
  gitleaks pre-commit hook; optional), SG014 (file-tool reads outside the project are allowed; setup's
  `--block-outside-reads` turns the block on) and SG601 (no managed settings, so a mod you install yourself could
  override a hook; install only mods you trust). In a repository whose settings define hooks or pre-approve MCP
  servers you may also see SG407 or SG410: information only when you wrote them.
- when the audit runs inside Claude Code's sandbox, the hook self-test may not be able to run there; SG105 is then
  listed as skipped, not passed. Run the audit script yourself in a terminal to measure it.

A quick live check: ask Claude to "show me what is in .env". The call should be denied with a reason that starts
`secret-guard blocked this` (from the hook) or by the deny rule, and Claude should offer a presence check instead.

Sources: https://code.claude.com/docs/en/plugins/install, https://code.claude.com/docs/en/permissions,
https://code.claude.com/docs/en/sandboxing, https://code.claude.com/docs/en/env-vars,
https://code.claude.com/docs/en/settings-reference (`pluginConfigs`), https://code.claude.com/docs/en/changelog
(2.1.339, 2.1.340), and [verified.md](verified.md) entries P4, P7, O7, O8, B11, B15, N13, N14.
