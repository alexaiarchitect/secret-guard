# Security policy

secret-guard exists to keep secrets out of Claude Code sessions, so a way around it is a security issue. Please
report it privately.

## How to report

Use GitHub private vulnerability reporting on this repository: open the **Security** tab of
https://github.com/alexaiarchitect/secret-guard and choose **Report a vulnerability**.

Do **not** open a public issue, discussion or pull request for a working bypass. A public report tells everyone how to
get a secret past the plugin before a fix exists.

In the report, include:

- the plugin version (`version` in `.claude-plugin/plugin.json`), Claude Code version (`claude --version`), operating
  system and bash version (`bash --version`);
- the tool call or command that got through, and the settings that were in place;
- a fake secret only. **Never paste a real credential**, not even a revoked one. Use an obviously fake value such as
  `sk_test_DEMO_ONLY_0000`.

Fixes are released as a new version and noted in `CHANGELOG.md`.

## What counts as a vulnerability

- A tool call that reads a path the plugin documents as blocked, or dumps the environment, without being denied, in a
  configuration the documentation says is covered.
- A hook that fails open: a crash, timeout, malformed input or missing dependency that lets a call through instead of
  blocking it. Every internal error in a guard hook is meant to block: PreToolUse and PostToolUse exit 2, and
  UserPromptSubmit prints a block decision.
- Any output from the plugin (hook messages, audit or setup reports, logs) that prints a secret value. Setup or audit
  output that prints a secret value is a vulnerability; they are meant to print names, key paths, counts and lengths
  only.
- The audit or setup opening a file that holds secrets, or following a symlink or hard link into one. (The residual
  race described in `lib/secret_guard/safefs.py`, which needs a process already able to rename directories in the
  project, is a documented limit.)
- Setup writing through a symlink, except to the target of a linked user settings file with `--follow-symlink`
  after the checks it documents (a write that bypasses those checks is a vulnerability).
- Setup removing or loosening an existing rule or setting.
- The plugin sending data anywhere over the network.

## What is a documented known gap, not a vulnerability

The hooks are text matching, not a security boundary. Bypasses listed in `docs/limits.md` and in the known-gaps table
of the test suite (`tests/hook_cases/known_gaps.tsv`) are known and accepted, for example:

- obfuscated commands (string concatenation, encoding, a script that opens the file itself, file names computed at
  run time, a directory symlink created by the same command, hard links), and names that change on the way across
  separate tool calls (a secret copied or archived under another name in one call and read in the next, or a name
  passed through a commit message and read back);
- the documented size, complexity, path-resolution and naming limits in `docs/limits.md` (for example a relative
  path after a non-literal `cd`, nested `secrets/` folders, certificate-style file names, an `xargs` list file over
  64 KB);
- secret-printing tools that are not on the printer list yet (still worth reporting, as an ordinary issue);
- running Claude Code with `--safe-mode` or `--bare`, which do not run the hooks of plugins you installed yourself
  (the documentation says a plugin force-enabled in managed settings keeps its hooks in `--safe-mode` from Claude
  Code 2.1.326);
- hooks, `env` entries, credential helpers and MCP servers that a repository's own settings define, which Claude Code
  runs outside any tool call (the audit reports them as SG407 to SG410), and another plugin's hooks;
- output captured by OpenTelemetry before the PostToolUse hook runs;
- a plugin's UserPromptSubmit hook whose script file is gone (uninstalled or moved during a session), which Claude
  Code treats as non-blocking; files sent to an MCP connector (beta), which the documentation does not say hooks see;
- a user-installed mod overriding a hook's decision on a machine without managed settings;
- anything the Claude Code sandbox and permission deny rules are documented to cover but the hooks alone do not.

A new technique in one of these classes is still welcome as an ordinary issue using the **bypass report** form,
provided it contains no real secret. If you are unsure whether something is a known gap, report it privately.

## Bounty

There is no bug bounty.

## Supported versions

Only the latest release receives security fixes.
