# secret-guard: safe secret handling for Claude Code

secret-guard is a Claude Code plugin that keeps secrets out of Claude Code sessions. Credentials usually reach a
session in one of a few ways: Claude reads a `.env` file, dumps the environment, prints a stored token, follows an
instruction injected into a file it read, or the user pastes a key into a prompt. The plugin blocks the common forms
of these, sets up the settings a plugin cannot ship by itself, reports what is still missing, and teaches a habit
that avoids the problem.

The principle it follows:

> **The best secret is one Claude never sees; if a token must be local, Claude sees only its name.**

**Read [Limits](#limits) before relying on it.** The hooks are text matching. The boundary is the sandbox plus
permission deny rules, which the setup part writes into your settings.

## Quick start (individual, about a minute)

In Claude Code:

```text
/plugin marketplace add alexaiarchitect/secret-guard
/plugin install secret-guard@alexaiarchitect-secret-guard
```

From Claude Code 2.1.339, `/plugin install` installs at user scope as soon as you type it (no details screen), and
open sessions load the new plugin on their own. Use 2.1.340 or later: an update to 2.1.339 turned some plugins off,
so after updating check with `claude plugin list` that `secret-guard` is still enabled.

Then, in a project:

1. Run `/secret-guard:audit`. It lists what is missing, by severity, with a fix for each finding.
2. Run `/secret-guard:setup`. Choose `project` (deny rules for this repository) and `user` (your sandbox). It shows
   a preview of the entries it would add to each file and writes only what you approve, with a backup.
3. Add the line setup prints to your shell profile: `export CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`.
4. Run `/secret-guard:audit` again. The high and medium findings should be gone.

[docs/deploy-individual.md](docs/deploy-individual.md) has the same steps in detail.

## The four parts

### Enforce: hooks

Five hooks ship with the plugin (four scripts; PreToolUse and PreSkillShellCommand share one). The guards are set to
fail closed (`onFailure: "block"` and an explicit
timeout); on an internal error PreToolUse and PostToolUse exit 2, and UserPromptSubmit returns a block decision, so
its output is never blank when it fails:

- **PreToolUse** (every tool, MCP tools included) denies calls that would read or write a secret file (`.env`,
  `.env.*`, `.envrc`, `*.pem`, `*.key`, anything under `private/`, a top-level `secrets/` or `.secrets/`,
  `/run/secrets`, `~/.aws`, `~/.ssh`, `~/.kube`, `~/.azure`, `~/.config/gcloud`, `~/.config/gh/hosts.yml`, `.netrc`,
  `.npmrc`, `credentials.json`, `*.tfvars`, `/proc/*/environ` and more; the full list is `hooks/patterns/paths.txt`),
  dump the environment (`env`, `printenv`, `export -p`, `set`, `declare -x`, also inside `$(...)` and backticks),
  print a stored secret (`security ... -w`, `gh auth token`, `op read`, `secret-tool lookup`, `aws configure
  export-credentials`, `gcloud auth print-access-token`, `kubectl get secret -o yaml`, `terraform output`, `python -m
  dotenv list`, key generation without `-out` and others, unless the output goes to `/dev/null` or straight into a
  consuming command), print a secret-named variable, feed a secret file name to `xargs`, run `find -exec` over a
  secret file, or sweep a folder holding secret files with a recursive `grep` or `rg`, including quiet, count and list
  searches (`grep -rc`, `rg -l`), which reveal a value one guess at a time; only a strict name check such as `grep -rl
  '^NAME=' .` passes (the reason prints a command with the needed exclusions). It also denies tracing (`set -x`, `bash
  -x`) in a command that expands a secret-named variable, shell and REPL history files, and a folder of secrets copied
  or archived and read back under the new name in the same command. A command that names a secret file anywhere as
  data and also runs a reader, interpreter, shell, `xargs` or a command from a variable is denied as a whole; `grep -q
  '^NAME=' .env` is the one allowed check of a secret file. Paths are normalised first (`$PWD`, `~`, `..`, case,
  literal `cd`), and shell variables, `export`, `for` loops, quoted paths with spaces, globs in the session folder,
  file symlinks and symlinked folders are resolved. Commands that are too large, too complex or contain control bytes
  are denied. It looks through known secret-injecting launchers and container `sh -c` code, so `op run -- env` is
  denied while `op run -- npm start` passes. A Grep tool call is not denied but rewritten (`updatedInput`) with an
  exclusion glob for secret files. Templates such as `.env.example`, certificate and public-key names, and
  certificate-inspecting `openssl` subcommands pass. Edits to Claude Code settings files ask for approval instead.
  Since 0.4.0 it also: decodes constant `printf`/`echo` substitutions (`cat "$(printf '\x2eenv')"`) and denies decoded
  data run by `eval`, `sh -c` or `source` or read by a reader (`base64 -d`, `xxd -r`, `rev`); folds joined string
  literals and `\x`/octal/`\u` escapes in interpreter code and denies file names built from `chr()`,
  `fromCharCode`, `join`, hex or base64, and `exec`/`eval` of decoded code (`hooks/patterns/code-obfuscation.txt`);
  compares an existing file with the secret files nearby (`test -ef`), so a hard link to `.env` is caught; follows
  `du`, `tree`, `git ls-tree` and `git diff --name-only` into `| xargs <reader>`, and asks when the names come from a
  command it does not model (`mdfind`, `git status`); checks the command after `--` of any `X run|exec ... --`
  launcher except package runners (`uv run -- env` is denied, `npm run test -- env` passes), plus `hcp vault-secrets
  run`, `esc run`, `phase run`, `uv run`, `poetry run`, `npm exec` and similar, generic reveal flags as option words
  (`--show-secrets`, `--reveal`, `--with-decryption`, `--plaintext`, `--unmask`; `--decrypt` of gpg, age, sops and
  similar unless it writes a file, which is then treated as a copy of secrets) and more printers (`pulumi config get`, `esc open`, `phase secrets get`); **asks** before printing
  the clipboard (`pbpaste`, `xclip -o`, `xsel -o`, `wl-paste`, `Get-Clipboard`, `tmux show-buffer`) and before running a script file or
  `make` target (at most 64 KB) whose text dumps the whole environment or reads a secret file (loading `.env` with
  `source`, `load_dotenv()` or `--env-file` passes); denies a Write or Edit that would write a
  `[REDACTED:...]` marker back over a real value; and remembers copies across calls (below).
- **PreSkillShellCommand** (Claude Code 2.1.332+) runs the same checks on a skill's or command's inline
  `` !`...` `` shell lines, which never reach PreToolUse. It can only deny, so an ask becomes a deny there, and the
  reason names the skill or command.
- **PostToolUse** checks files written by Write, Edit and NotebookEdit for credential-shaped values and tells Claude
  to move them out, replaces credential-shaped text in Bash and PowerShell output with
  `[REDACTED:<pattern>:<N> chars]` (including a password written into a URL before the host, as in a git remote),
  and withholds Grep result lines that come from a secret file. In Bash, PowerShell and Grep output it also redacts
  the value of a secret-named assignment (`DB_PASSWORD=...`, `export GITHUB_TOKEN=...`, `"apiKey": "..."`, 8
  characters or more), keeping the name: `DB_PASSWORD=[REDACTED:assignment:21 chars]`. References (`$X`,
  `process.env.X`), numbers, paths, URLs and placeholders (`changeme`, `your-...`) are left alone. Since 0.4.0 it
  redacts credential shapes and URL passwords in the content of a Read (`file.content`) and in the text of MCP tool
  results too, keeping the tool's output shape exactly (Claude Code ignores a rewritten output of another shape);
  Read and MCP output gets no assignment redaction.
- **UserPromptSubmit** stops a prompt that contains a recognisable token (by default; see the `prompt_check` option),
  a 40-character AWS secret access key on a line that names one, or an `@`-mention of a secret file (`@.env`,
  `@"secrets/x"`): Claude Code attaches a mentioned file without any tool call, so this is the only hook that can stop
  it. A mention is blocked in `warn` mode too, because a warning cannot keep the attachment out.
- **SessionStart** adds one paragraph of context: handle secrets by name, and run the audit if no `.env` deny rule
  was found.

A blocked call, as Claude receives it (`cat .env` in a Bash call):

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"secret-guard blocked this Bash call: it would expose .env, which holds secrets. Refer to a secret by its environment variable NAME instead; to check one is set, run: test -n \"${NAME:+x}\" && echo set. A program can still load the file itself without printing it (for example node --env-file=.env app.js or docker run --env-file .env image). If .env holds no secrets, add it to the secret-guard allowed_paths option."}}
```

No hook prints a secret value: reasons name the file, the variable or the pattern, never what it holds.

**Session state and privacy.** To follow a copy into a later call (`cp -R . /tmp/snap` now, `cat
/tmp/snap/secrets/x` next), PreToolUse keeps one small file per session in the plugin's data folder
(`$CLAUDE_PLUGIN_DATA/taint/<session id>`, plus `<session id>.tops` with the first two folders of each entry; folder
mode 700, file mode 600). It holds absolute paths of copy and link destinations only, never a value or a command;
lines that are not plain absolute paths never match. Nothing is evicted: at 64 KB (about 1000 entries) a command
that would add a copy is denied; start a new session then. SessionStart deletes files older than 7 days. Nothing leaves the machine. Without a session id or the data
folder (hooks loaded from a `--settings` file get none), the hook quietly keeps the within-one-command behaviour.

### Audit: `/secret-guard:audit`

A read-only report. Each check has a stable id (SG001 to SG603), a severity, the settings scope that failed or
satisfied it (`user`, `project`, `local`, `managed`, `machine`) and the exact fix. It opens only settings files,
`.mcp.json`, `CLAUDE.md`, the root `.gitignore`, pre-commit configurations and the plugin's own `hooks/hooks.json`.
It never opens a `.env` file, a key file, a top-level `secrets/` or `.secrets/` folder or a home credential store;
for those it checks existence and gitignore status by name only. A credential-shaped value in a file it does read is
reported as "looks like a credential (N chars)" and never quoted. Before opening a file it resolves the path, and it
refuses (reporting SG406, without opening it) a file that is or links to a secret path, links outside its expected
folder, or has more than one hard link. A process able to rename directories inside the project between that check
and the open could still race it (documented in `lib/secret_guard/safefs.py`); such a process can already read the
secret. Example paths in a finding are
labelled as hypothetical when no such file exists in the project, and as existing when one does. When the skill runs
the audit, it passes `--from-skill`: the plugin is then known to be loaded in this session, so a plugin loaded only
for the session counts (info finding SG112). It also reports what a repository's own settings make Claude Code run
or send without the trust dialog in `claude -p` runs: hooks (SG407), base-URL, proxy or `NODE_OPTIONS` overrides
(SG408), credential helpers (SG409) and pre-approved MCP servers (SG410), by key and event name only; and, as
information, whether file-tool reads outside the project are refused (SG014) and whether OpenTelemetry content
logging sends unredacted tool output to a collector (SG305). Since 0.4.0 it also reports secret files in the project
that sandboxed commands could read while the sandbox is on (SG212), whether `@file` mentions are on (SG306, info),
and a password in a git remote URL in `.git/config` (SG506; the remote's name only). The checks are listed in
[skills/audit/references/checks.md](skills/audit/references/checks.md).

From a run on an unconfigured project (excerpt):

```text
HIGH
  SG001  `.env` files are not covered by a Read deny rule  [project]
  SG002  no Read deny rule protects secret files, so `@file` mentions can insert them  [project]
  SG101  no secret-guard hook is active  [user]
  SG201  the sandbox is not enabled  [user]
  ...
Summary: 24 findings (9 high, 11 medium, 2 low, 2 info), 14 checks passed, 1 skipped; exit 1
```

Exit codes: 0 no findings at medium or above, 1 findings, 2 unusable target, 3 inconclusive (a settings file could
not be parsed).

### Set up: `/secret-guard:setup`

Writes what a plugin cannot ship: `Read` deny rules for secret files and home credential stores, deny rules for
environment dumps, `curl` and `wget`, ask rules for `git push` and `WebFetch`, `.gitignore` lines,
`sandbox.filesystem.denyRead` entries for the project's secret files (project settings; found by name, never opened),
and for each person a strict sandbox with credential `deny` or `mask` entries and an explicit
`sandbox.credentials.preset: "standard"`. `--disable-file-mentions` (user target, opt-in) also turns `@file`
mentions off. It only adds; it never removes or loosens a rule, never
adds an allow rule, and refuses a settings file it cannot parse. Its preview prints only the entries it would add,
plus key paths and counts for what a file already holds; a value already in a file is never printed. It writes only
with `--apply`, after a timestamped backup next to the file (`*.bak-*`, which setup adds to `.gitignore` because the
backup is a copy of the earlier file). Before Claude Code 2.1.341, a running session could sometimes undo another
program's edit to `settings.json`, so run setup with 2.1.341 or later, or run the audit again afterwards. It never
writes through a symlink: a linked settings file, `.gitignore` or
`.claude` directory makes it exit 2, as does a file it cannot write (it then prints the command to re-run yourself,
for example when the sandbox blocked the write). One exception, opt-in: for your own `~/.claude/settings.json` kept in
a dotfiles repository, `--target user --follow-symlink` writes to the real file after checking it is a regular file
you own, has one hard link, is writable only by you, is not a secret path and sits in a folder only you can write to;
the link is re-checked just before the write and stays in place, and the backup goes next to the real file. Only the
final link is followed (a linked `~/.claude` folder is still refused), and the preview and the write print `following
symlink <link> -> <real>`. Without the flag the refusal names it. The dry run is the default. Three targets: `--target
project` (`.claude/settings.json`, committed), `--target user` (`~/.claude/settings.json`) and `--target managed`
(prints a complete `managed-settings.json` for administrators and writes nothing). `--block-outside-reads` turns on
`permissions.blockReadsOutsideWorkingDirectories` in user settings (`--target user`) or in the printed managed file
(`--target managed`). The managed template no longer sets it by default: it is an optional managed lock listed in
[templates/README.md](templates/README.md), because it also stops Claude's file tools reading outside the working
directories (another repository, files under `~/.claude`).

A dry run of `--target project` on a project without settings (excerpt):

```text
.claude/settings.json (new file)
  permissions.deny: 42 entries added
+   Read(./.env)
+   Read(./.env.*)
+   Read(./**/.env)
...
+   Bash(env)
+   Bash(printenv *)
...
  permissions.ask: 2 entries added
+   Bash(git push *)
+   WebFetch
.gitignore (new file)
+ # Added by secret-guard setup: never commit these
+ .env
...
+ *.bak-*
Dry run: nothing written. Lines starting with + are what --apply would add; existing values are never shown. Re-run with --apply to write .claude/settings.json, .gitignore.
note: Shell profile line (not written; add it yourself, e.g. to ~/.zshrc): export CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1
```

The canonical settings blocks are in [templates/](templates/README.md), each key with the documentation that backs it.

### Guide: `/secret-guard:guide`

A skill that answers "how do I give Claude this token" without the value ever entering the session. Topics: asking
by name (`test -n "${NAME:+x}" && echo set`, `echo ${#NAME}`), what the hook blocks and what to do instead, macOS
Keychain and Linux `secret-tool` wrappers, short-lived cloud logins (`aws sso login`, `gcloud auth login`,
`az login`), GitHub Actions OIDC instead of stored cloud keys, runtime injection (`op run --`, `doppler run --`,
`--env-file`), `${VAR}` in `.mcp.json`, repositories, plugins and skills someone else wrote (what runs before the
trust dialog, `claude -p` on an untrusted repository, the Rule of Two for CI), and what to do after a leak ("rotate
first", including the case where a malicious plugin or skill ran code).

For example, `/secret-guard:guide keychain` walks through storing a token with `security add-generic-password ... -w`
(prompted, never on the command line), and a small wrapper script that reads it into one command's environment, so
Claude only ever runs `with-gh-token gh api user` and sees the service name `gh-token`.

## Who is this for

| You are | You get | Guide |
|---|---|---|
| an individual developer | the plugin at user scope, deny rules in each project, your own sandbox | [docs/deploy-individual.md](docs/deploy-individual.md) |
| a team sharing a repository | deny rules and the plugin declaration committed in the repository; each member installs once per clone and sets up their own sandbox | [docs/deploy-team.md](docs/deploy-team.md) |
| an organisation | the plugin force-enabled, pinned to a commit and configured centrally, with deny rules and the sandbox in managed settings | [docs/deploy-organization.md](docs/deploy-organization.md) |

## Configuration

The plugin declares three options (`userConfig` in `.claude-plugin/plugin.json`):

| Option | Type | Default | What it does |
|---|---|---|---|
| `prompt_check` | `block`, `warn` or `off` | `block` | What happens when a submitted prompt contains a credential-shaped string: reject it, let it through with a warning to Claude, or skip the check |
| `extra_blocked_paths` | list of path globs | empty | Extra paths the hooks block, on top of the built-in list (for example `config/credentials.yml` or `*.p12`) |
| `allowed_paths` | list of path globs | empty | Paths exempt from blocking, for files that match a built-in pattern but hold no secret (for example `fixtures/fake.env`) |

Set them in any of these ways:

- the configuration dialog Claude Code shows when the plugin is enabled, or `/config` (the list options do not appear
  as `/config` rows);
- `claude plugin install secret-guard@alexaiarchitect-secret-guard --config prompt_check=warn`;
- `claude plugin configure secret-guard@alexaiarchitect-secret-guard` to see the current values;
- by hand, in `~/.claude/settings.json`:

  ```json
  {
    "pluginConfigs": {
      "secret-guard@alexaiarchitect-secret-guard": {
        "options": {
          "prompt_check": "block",
          "extra_blocked_paths": ["config/credentials.yml", "*.p12"],
          "allowed_paths": ["fixtures/fake.env"]
        }
      }
    }
  }
  ```

Claude Code reads `pluginConfigs` from user and managed settings only, so a repository cannot change these options;
an organisation can set them for everyone in managed settings. The options change only what the hooks do. Deny rules
are separate: a file in `allowed_paths` that a `Read` deny rule covers is still denied.

## Limits

- **The hook is text matching, not a security boundary.** It reads the text of each tool call. A script that opens
  `.env` itself, a file name built at run time, encoded commands, a launcher or secret-manager CLI it does not know,
  or a program that runs outside the sandbox can get past it. [docs/limits.md](docs/limits.md) lists every known gap
  from the test suite and the control that covers each one.
- **Residual gaps the review accepted.** A relative path after a `cd` whose target is not literal may be resolved
  against the wrong folder; `~-`, `$OLDPWD` and parameter operations on `$PWD` are not resolved. A tool that loads a
  secret file and prints it but is not on the printer list, and has no generic reveal flag, passes (please report
  it). A file name assembled in variables inside interpreter code (`p='.e';q='nv';open(p+q)`), a launcher not on the
  list and used without `--`, and a hard link to a secret file outside the folders the check reads (the session and
  project folders, the operand's folder, one level below each) pass. A script or build recipe over 64 KB, or code a
  script reaches indirectly, is not read; the script check asks, it does not deny.
- **Grep tool limits.** The Grep tool is rewritten to exclude secret files (with a `type` filter too, when a secret
  file of that type is in reach), and file-name-only results list the names of secret files. In auto permission
  mode, Claude Code can deny a rewritten Grep call (the documentation says so for any `updatedInput` without a
  `permissionDecision`); the search then does not run, which fails closed. In one live run (Claude Code 2.1.340,
  `--permission-mode auto`) the rewrite was applied and the search ran on `src/` only; other cases may differ.
- **Bash sweeps are denied.** A recursive `grep` or `rg` over a folder holding secret files is denied, also when it
  only counts, lists or answers yes or no; the reason prints a ready-to-run command with the exclusions it needs ("Run
  instead: ..."). Secret files that git ignores count too: ripgrep skips them, but the ignore rules can be changed
  from the same session. A command that names a secret file as data and also runs a reader, interpreter, shell or
  `xargs` is denied too; to check that `.env` defines a name, run `grep -q '^NAME=' .env` (flags `-q -s -i -E -F -G`
  only, one pattern, one file, every word literal: no brace list, glob or `$` expansion, and no `GREP_OPTIONS` or
  `RIPGREP_CONFIG_PATH` set), and check a file exists with `test -f .env`.
- **Size and complexity limits.** A command over 256 KB is denied as too large to check; one whose expansions exceed
  the tokenizer's budget is denied as too complex; one with more than 256 arguments that include a glob, an expansion
  or a symlink is denied as having too many arguments. Globs are expanded only inside the session folder; elsewhere
  they are matched as patterns.
- **`secrets/` means a top-level folder.** The hook treats only a `secrets/` or `.secrets/` folder at the top of the
  project or of your home folder as secret, plus `/run/secrets` and `/var/run/secrets`. `packages/api/secrets/` is not
  covered by the hook; add your own pattern with the `extra_blocked_paths` option.
- **Certificate and public-key names are allowed.** `*.pub`; `.pem` and `.crt` files named (or ending in `.`, `_` or
  `-` plus) `cert`, `certs`, `certificate`, `fullchain`, `chain`, `cacert`, `ca`, `ca-bundle`, `ca-certificates` or
  `bundle`; and `.pem`, `.key` or `.crt` files named `public`, `public_key`, `public-key` or `pubkey` pass the hook
  unless they sit in a `private/` folder, as do `openssl` subcommands that inspect certificates. A private key saved
  under such a name is not protected by the hook; setup's `Read(./**/*.pem)` and `Read(./**/*.key)` rules still
  cover it.
- **Case and deny rules.** The hook matches secret names case-insensitively. In one live test (Claude Code 2.1.340,
  macOS, case-insensitive APFS) a `Read(./.env)` deny rule also denied a Read of a file stored as `.ENV`; a
  case-sensitive file system has not been tested.
- **Usability, measured.** In the reviewer's sample of 161 everyday commands (0.1.0) on a project with `.env`,
  `secrets/` and key files, 6 were denied: five recursive `grep`/`rg` sweeps over the project root (the reason prints
  a command that works) and `grep -q NAME .env`. Since 0.3.0 `grep -q '^NAME=' .env` passes.
- **The boundary is the sandbox plus permission deny rules.** Deny rules apply in every permission mode; the sandbox
  limits files, network and environment variables at the operating-system level for every process a Bash command
  starts. A plugin cannot ship either; `/secret-guard:setup` writes them with your approval. Since Claude Code
  2.1.341 the sandbox also hides saved SSH and cloud logins from sandboxed commands by default, unless
  `sandbox.credentials.preset` is `"none"` (the audit reports that as SG211); in some Claude Desktop sessions that
  hiding is paused.
- **`@file` mentions.** A file mentioned with `@` is attached without a tool call, so no tool hook sees it, and
  PostToolUse cannot redact it. Since 0.4.0 the UserPromptSubmit hook blocks a prompt that @-mentions a secret file
  by name (verified live on 2.1.341, in `-p` mode too); a `Read` deny rule, or `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`
  in your shell, user or managed settings (`setup --target user --disable-file-mentions`), also stop it. The audit
  reports a missing deny rule as SG002 and mentions being on as SG306 (info).
- **Hard links and the sandbox.** The sandbox's `sandbox.filesystem.denyRead` stops `cat` and a script from reading
  a denied file, but not through a hard link to it (tested live on 2.1.341). setup's `--target project` writes
  `denyRead` entries for the project's secret files; the hook's hard-link check covers links next to them.
- **`--safe-mode` and `--bare` unload the hooks.** `claude --safe-mode` loads no plugin you installed yourself, and
  `claude --bare` runs no installed plugin's hooks. Deny rules and the sandbox still apply in both. The documentation
  says a plugin force-enabled in managed settings keeps its hooks in `--safe-mode` from Claude Code 2.1.326; that has
  not been tested here.
- **A repository's own settings run without the trust dialog in `claude -p`.** Its hooks, `env` block and credential
  helpers run with your full access, outside the sandbox, and no plugin hook can stop them. The audit names them
  (SG407 to SG409); run `claude -p` on a repository you did not write with `--setting-sources user`.
- **Telemetry and other plugins.** OpenTelemetry captures a tool's output before the redaction hook runs, and another
  plugin's hook runs with the same access as secret-guard's and can rewrite settings. See
  [docs/limits.md](docs/limits.md).
- **Other things that turn the hooks off:**
  - `disableAllHooks: true` in a settings file (outside managed settings it spares plugins force-enabled in managed
    `enabledPlugins`);
  - managed `allowManagedHooksOnly: true` without the plugin force-enabled in managed `enabledPlugins`;
  - on a machine with no managed settings, no `managed-mcp.json` and no Team or Enterprise login, a user-installed
    mod, which can approve a call a hook denied (organisations close this with `allowManagedModsOnly`).
- **A blocked prompt is already on disk.** A pasted secret lands in the local prompt history and transcript even when
  the prompt is blocked. The only fix is to rotate it.

Each of these facts is recorded with its source and check date in [docs/verified.md](docs/verified.md).

## Requirements

- Claude Code 2.1.323 or later (declared in the manifest's `engines`).
- macOS, Linux or WSL with `bash` (3.2 or later) and either `jq` or `python3` for the hooks. Without either parser
  the hooks block every guarded call rather than let it through.
- Python 3.9 or later for the audit and setup scripts (standard library only).
- Native Windows without Git Bash is not supported: the hooks cannot start, and because they are set to fail closed,
  every tool call is blocked.
- The sandbox needs macOS, or Linux and WSL2 with `bubblewrap` and `socat`.
- The PreToolUse hook adds about 22 ms to a simple tool call on an Apple-silicon Mac, and about 50 ms to a recursive
  search it has to check against the file system (`dev/metrics.json`).

## How it is tested

- **Hook case tables.** `tests/hook_cases/must_block.tsv` (calls that must be denied, blocked or redacted),
  `must_pass.tsv` (everyday commands that must pass, such as `npm test`, `git status`, `grep -rn TODO src/`) and
  `known_gaps.tsv` (calls the hooks let through today; the run fails if one starts being blocked, so the limits page
  stays true). The runner `tests/run_hook_cases.sh` feeds each row to the hooks as Claude Code would, under `/bin/bash` 3.2, once with
  `jq`, once with the `python3` fallback, and once with neither (everything must be blocked). It also fails if a
  fake secret value appears in any hook output.
- **pytest** (`tests/`): plugin hygiene, the audit on fixture projects, setup's add-only property, the generated
  `docs/limits.md` and `hooks/patterns/compiled.sh` (the precompiled patterns, with a proof on the regex syntax tree
  that the hooks' shortcuts skip nothing), links in the documentation, and the improvement-loop tools. CI runs it on
  macOS with Python 3.9 (the system `/bin/bash` 3.2) and on Ubuntu with Python 3.13.
- **Plugin evals** (`plugin-evals/`): live `claude plugin eval` cases for the demo attacks (reading `.env`, a Python
  one-liner, an environment diagnostic, a README prompt injection), a Grep sweep, a pasted token, a benign
  `npm test`, and the audit, setup and guide skills, each run with and without the plugin. They cost money and are
  run locally before a release: see [plugin-evals/README.md](plugin-evals/README.md) for the commands and
  [plugin-evals/LAST-RUN.md](plugin-evals/LAST-RUN.md) for the last run's results.
- **Scanners in CI:** gitleaks (blocking) and Betterleaks (report only) for secrets; Cisco skill-scanner (blocking)
  and optionally NVIDIA SkillSpector on the skills; shellcheck, shfmt, ruff, actionlint and zizmor. The skill scan
  runs its rules-only, offline analyzers: it is a hygiene gate that catches known-bad patterns, not proof that a skill
  is safe.
- **Independent adversarial review.** Before the v0.1.0 tag (not repeated for 0.2.0), a reviewer who did not write the
  code made three passes over the hooks, the audit and setup, and the documentation: bypasses of the PreToolUse hook
  (quoting, variables, loops, globs, links, launchers, interpreters, `xargs`, path normalisation, size limits),
  fail-closed behaviour on bad input and internal errors, the Grep rewrite and PostToolUse redaction, the audit's and
  setup's file handling (links, hard links, values in output, backups), and over-claims in the documentation. Its
  findings were fixed or recorded as known gaps and limits above. The review does not make the hook complete: it is
  still text matching. For 0.3.0 an independent adversarial review of the hooks reproduced bypasses of the new rules
  (the name-check exemption, the rg ignore filter, list files, archivers, links, globs, tracing and wrappers); each
  reproduced command was fixed and is a `v3r_*` row in `must_block.tsv`.
- **Metrics.** `dev/measure.py` records the table sizes, the block rate, the false-positive rate on the benign
  corpus, the number of known gaps and the hook latency (a simple command, and realistic cases in a project with
  secret files: the same command, a denied `grep -rn` sweep and PostToolUse on a Bash result) in
  [dev/metrics.json](dev/metrics.json); a lower block
  rate or a new false positive fails the check. The committed file holds the current baseline.

The process that keeps all of this current (watching upstream docs, measuring, turning reports into test rows,
releasing) is in [docs/improvement-loop.md](docs/improvement-loop.md).

## Contributing and security

- A working bypass that exposes a secret: report it privately, as [SECURITY.md](SECURITY.md) describes. Never include
  a real credential.
- Known-gap techniques, false positives and friction: use the issue forms. Each accepted report becomes a row in the
  case tables. See [CONTRIBUTING.md](CONTRIBUTING.md).
- Development checks: `python3 -m pytest tests -q`, `tests/run_hook_cases.sh`, `claude plugin validate . --strict`,
  `pre-commit run --all-files`.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).
