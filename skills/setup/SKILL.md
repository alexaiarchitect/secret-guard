---
name: setup
description: >-
  Proposes and writes the settings a plugin cannot ship: Read deny rules for
  .env files, secrets/, private keys and home credential stores, deny rules for
  env dumps, curl and wget, ask rules for git push and WebFetch, .gitignore
  lines, and for each person a strict sandbox with credential deny or mask
  entries; for organisations it prints a complete managed-settings.json that
  force-enables the plugin. Add-only: it never removes or loosens a rule,
  previews additions first, writes only after confirmation, and backs up
  every file it changes. Use when the user says "set up secret-guard", "protect
  my .env from Claude", "add the deny rules", "turn on the sandbox for my
  tokens", "mask my GitHub token", "roll this out to my team", or "give me the
  managed settings for our org", or after an audit reported findings. Don't use
  to inspect settings without changing them (use /secret-guard:audit), to edit
  a shell profile or system paths (it prints those lines instead), or to read
  or check any secret value.
argument-hint: "[project-dir] --target user|project|managed [--env-var NAME[:deny|mask[:hosts]]]"
allowed-tools: Read, Grep, Glob, AskUserQuestion, Bash(python3 *)
license: Apache-2.0
---

# Set up secret-guard's settings, add-only

A plugin can enforce only through hooks; deny rules and the sandbox have to be
written into settings files. This skill proposes them, previews exactly what is added,
and writes only what the user approves. Three audiences, three targets:

| Audience | Target | File |
|---|---|---|
| a repository (committed, shared) | `--target project` | `.claude/settings.json` + `.gitignore` |
| one person on one machine | `--target user` | `~/.claude/settings.json` |
| an organisation's admins | `--target managed` | printed only; admins deploy it |

An individual usually wants both `project` and `user`. A team commits the
project part; each member runs the user part. `${CLAUDE_SKILL_DIR}` is this
skill's directory; the audit is at `${CLAUDE_SKILL_DIR}/../audit/scripts/audit.py`.

## Flow

1. **Discover.** Run the audit first, so the proposal answers real findings:

   ```bash
   python3 ${CLAUDE_SKILL_DIR}/../audit/scripts/audit.py <project> --from-skill
   ```

2. **Report.** Summarise the findings by who fixes them: project rules and
   `.gitignore`, the user's sandbox, organisation policy, the shell profile.

3. **Offer options.** Ask which targets to prepare. For `--target user`, ask
   which credential variables the user exports, **by name only**, and for each
   whether to `deny` it (removed from sandboxed commands) or `mask` it (the
   command sees a placeholder; the sandbox proxy substitutes the real value for
   the listed hosts). Never ask for, print or read a value. Explain that `mask`
   needs `network.tlsTerminate`, which is experimental, and that its hosts are
   added to `network.allowedDomains`. Ask for any other hosts the tools need.
   Offer `--block-outside-reads` as an option: Claude's file tools then refuse
   reads outside the working directories in every mode (Claude Code v2.1.257+),
   so a credential store no rule names is refused too; the cost is an
   `/add-dir` for each outside folder Claude should read. It does not cover
   shell commands; the sandbox does.

4. **Show the preview.** Dry run is the default and writes nothing:

   ```bash
   python3 ${CLAUDE_SKILL_DIR}/scripts/setup.py <project> --target project
   python3 ${CLAUDE_SKILL_DIR}/scripts/setup.py <project> --target user --env-var GITHUB_TOKEN:mask:api.github.com --env-var AWS_SECRET_ACCESS_KEY
   python3 ${CLAUDE_SKILL_DIR}/scripts/setup.py <project> --target managed --allow-domain api.github.com
   ```

   The preview is not a textual diff: lines starting with `+` are the entries
   that would be added; for what the file already holds it shows only key
   paths and counts, never a value, so it is safe to show in full. Show it in
   full, with any `warning:` lines (existing entries left as is that may not
   work) and the `note:` lines: the `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`
   profile line and, for teams, the per-clone install command. Setup prints
   those and never writes them. Never open the settings file yourself to show
   "the rest of it": it may hold `env` values.

5. **Confirm** with `AskUserQuestion` when it is available, one question per
   file that would change, naming the file and the number of added rules. When
   it is not (a non-interactive run), stop after the preview and ask in plain
   text, then end the turn. Never run `--apply` without an explicit yes from
   the user for that file; silence, "looks fine" about something else, or a
   previous turn's yes is not one.

6. **Apply** exactly what was confirmed, with the same arguments plus `--apply`:

   ```bash
   python3 ${CLAUDE_SKILL_DIR}/scripts/setup.py <project> --target project --apply
   ```

   Report each file written and its backup path. The managed target never
   writes; hand its JSON to the user with the deployment note it printed. If
   setup exits 2 with "could not be written" (the sandbox can block writes),
   do not retry another way: give the user the command it printed to run in a
   terminal. It leaves no partial file or backup behind.

7. **Verify.** Re-run the audit and show which ids moved to PASSED, and what
   remains for the user to do by hand (profile line, installing jq, installing
   the plugin in each clone).

## Decision rules

- **Add-only, always.** Existing deny, ask and allow rules stay as they are; no
  allow rule is ever added; a stricter sandbox value is never weakened. If the
  user wants a rule removed, they edit the file themselves.
- **Scope decides what works.** `mask` entries, `tlsTerminate` and plugin
  options are ignored in project settings, so they go to user or managed
  settings only. In user settings a `/path` rule means `~/.claude/path`; setup
  writes `~/` forms there.
- **Refusal is the safe answer.** Setup exits 2 and writes nothing for a
  settings file with comments, invalid JSON, `Infinity`/`NaN`, duplicate keys
  or invalid Unicode, and for a settings file, `.gitignore` or `.claude`
  directory that is a symlink (it never reads or writes through a link). Show
  the message; the user fixes the file by hand. Do not rewrite it yourself and
  do not follow the link to look.
- **Write through the script, not by hand.** Do not use Edit or Write on
  settings files to "apply" a preview: the script is what guarantees add-only,
  the backup and the refusal of unparseable files. If a permission prompt or
  hook asks about the write, it should match the command the user confirmed.
- **The sandbox can break logins.** Denying `~/.npmrc`, `~/.docker/config.json`,
  `~/.kube` or cloud stores stops sandboxed tools from using them. Say so before
  `--target user` is applied; mask the token or run that tool outside Claude.
- **Organisations pin.** The managed template carries a `ref` placeholder; ask
  for the reviewed 40-character commit SHA and pass `--ref`.
- **Hand over the managed file exactly as printed.** Change only `ref`. Never
  add a key and never drop a block: `pluginConfigs."cc-plugin-sec-default@builtin"`
  is the lock that stops user-installed mods overriding the hooks. Offer further
  lockdown keys (`allowManagedHooksOnly`, `permissions.disableBypassPermissionsMode`)
  separately, as optional, each with its side effect, and the plugin-source
  locks (`strictKnownMarketplaces`, `disableSideloadFlags`,
  `strictPluginOnlyCustomization`) listed in `templates/README.md`.
  `permissions.blockReadsOutsideWorkingDirectories` is one of those optional
  locks too (`--target managed --block-outside-reads` adds it): offer it with
  its side effect, since it changes what every developer's file tools may read.
- **Symlinked user settings.** When `~/.claude/settings.json` is a symlink
  (often into a dotfiles repository), setup refuses it and names
  `--follow-symlink`. Offer the flag only after the user confirms the link is
  theirs; setup then checks the real file (owned by the user, one hard link,
  not group- or other-writable, not a secret path, in a folder only the user
  can write), prints `following symlink A -> B`, re-checks the link right
  before writing, puts the backup next to the real file and leaves the link in
  place. A symlinked `.claude` directory is still refused, and the flag is
  rejected for the project and managed targets.

## Scripts

| Command | Does | Exit codes |
|---|---|---|
| `scripts/setup.py [PROJECT_DIR] --target user\|project\|managed [--env-var NAME[:deny\|mask[:host,host]]]... [--allow-domain D]... [--block-outside-reads] [--follow-symlink] [--ref SHA] [--dry-run\|--apply] [--json] [--home DIR]` | add-only merge with a value-free preview; backup on write; managed prints only | 0 done or nothing to do, 2 usage error or refused file |

Templates and the documentation behind each key: `templates/README.md` at the
plugin root.

## Completion checklist

- [ ] The audit ran before any proposal, and again after any write.
- [ ] Every preview was shown in full before asking, and nothing was written without `AskUserQuestion` approval.
- [ ] Variables were discussed by name only; no value was asked for, printed or read.
- [ ] `mask` was explained as experimental (needs `tlsTerminate`) and kept out of project settings.
- [ ] Each written file's backup path was reported, with the note that it holds a copy of the old file.
- [ ] The profile line and, for teams, the install command were given to the user, not written.
