---
name: audit
description: >-
  Read-only audit of how a project, a machine and an organisation keep secrets
  out of Claude Code sessions. Checks Read deny rules for .env, secrets/, keys
  and home credential stores, env-dump and network deny rules, the
  secret-guard hook and its self-test, the sandbox, the env scrub,
  credential-shaped values in .mcp.json, settings env and CLAUDE.md, hooks,
  base-URL or proxy overrides and credential helpers in a repository's own
  settings, telemetry content logging, .gitignore and managed-settings locks.
  Reports each finding with a stable SG id, severity, scope and exact fix. Use
  when the user says "audit my secrets setup", "is this project safe from
  leaking .env", "check my Claude Code security settings", "why can Claude
  read my .env", "what does this repo's .claude config run", or after setup
  to verify it. Don't use to change any file (use /secret-guard:setup), to
  learn how to store or inject a secret (use /secret-guard:guide), or to read
  or check a secret's value: the audit never opens secret files.
argument-hint: "[project-dir] [--json]"
allowed-tools: Read, Grep, Glob, AskUserQuestion, Bash(python3 *)
license: Apache-2.0
---

# Audit secret handling, read-only

The audit answers one question per check: would the settings in force stop
Claude from seeing this secret? It probes ("would a read of `<project>/.env`
be denied?") rather than string-matching, so a rule in managed or user settings
counts for the project, and every result names the scope it came from: `user`,
`project`, `local`, `managed` or `machine`.

`${CLAUDE_SKILL_DIR}` is this skill's directory; the setup skill's script is at
`${CLAUDE_SKILL_DIR}/../setup/scripts/setup.py`.

## Hard rule: never open a flagged file

Never read, `cat`, `grep`, `head`, `source` or otherwise open a `.env` file, a
key file, anything under `secrets/`, or `~/.aws`, `~/.ssh` and the other
credential stores to "check" a finding, and never ask the user to paste a value.
The audit already reports everything that is safe to know: the file exists, it
is or is not gitignored, a value "looks like a credential (N chars)". A value
that entered the conversation is in the transcript on disk; checking it is the
leak. If the user asks you to verify a value, explain why not and point to
`/secret-guard:guide` for a names-only diagnostic.

What the audit itself opens: settings files, `.mcp.json`, `CLAUDE.md`,
`.gitignore` and pre-commit configs, after resolving links. A link from one of
those to a secret, or out of its folder, is reported as SG406 and not opened;
do not follow it yourself either.

## Flow

1. **Discover.** Run the audit on the project (default: the current directory):

   ```bash
   python3 ${CLAUDE_SKILL_DIR}/scripts/audit.py <project> --from-skill
   ```

   Always pass `--from-skill`: this skill running proves the plugin is loaded,
   so a session-only load (`--plugin-dir`, an eval run) is reported as info
   SG112, not a missing hook. Add `--json` when you need to post-process. It
   also runs the plugin's hook self-test; `--no-selftest` skips it, and an
   inconclusive self-test (e.g. inside the sandbox) is listed as skipped.

2. **Report.** Show the summary line, then the findings grouped by severity,
   each with its id, its scope and its `Fix:` line exactly as printed. Say
   plainly what was **skipped** (not measured) and what was **inconclusive**
   (exit 3: a settings file or `.mcp.json` could not be parsed). Neither is a
   pass. Mention the PASSED section briefly; it shows which scope holds each
   control, which matters for teams and organisations. Paths under
   "Hypothetical example paths" are invented probes that show the gap; report
   as real only the files the audit marks "Exists here" (JSON `existing`),
   never the `example_paths`.

3. **Options.** Group the fixes by who applies them:
   - project rules and `.gitignore` (team, committed): setup `--target project`;
   - sandbox, credential lists, mask entries (each person): setup `--target user`;
   - organisation policy: setup `--target managed` prints a managed-settings.json;
   - shell profile (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`) and installing jq: the
     user does these by hand; setup prints the line, never edits a profile.
   Fix in this order: high findings first, then SG002/SG001 before the rest:
   the plugin's prompt hook blocks an `@` mention of a secret file by name, but
   a Read deny rule is the control that holds without the plugin.

4. **Confirm** with `AskUserQuestion` which group to fix now, then hand off to
   `/secret-guard:setup` with the chosen target. This skill writes nothing.

5. **Verify.** After setup has applied changes, re-run the audit and show which
   ids moved from findings to PASSED.

## Reading the result

| Exit | Meaning |
|---|---|
| 0 | no findings at medium or above (low and info may remain) |
| 1 | findings at medium or above |
| 2 | the project directory does not exist, or a usage error |
| 3 | inconclusive: a settings file or `.mcp.json` could not be parsed |

## Decision rules

- **The deny rule is not optional.** A file mentioned with `@` is inserted with
  no tool call, so no hook fires. Only a `Read` deny rule, or
  `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` in the shell, user or managed settings,
  stops it (SG002).
- **A rule's scope matters.** `/path` in user settings means `~/.claude/path`
  (SG011). `mask` and `tlsTerminate` in project or local settings are ignored
  (SG207). Plugin options in project settings are ignored.
- **The hook is text matching, not a boundary.** A passing SG101 does not make
  the sandbox findings optional: the sandbox is what holds against a script that
  opens `.env` itself.
- **Info is advice.** SG504 (gitleaks), SG601 (no managed settings), SG014
  (reads outside the working directories) and SG305 (telemetry content) do not
  fail the audit; offer them, do not insist.
- **Repository settings run without trust.** SG407 to SG410 report what a
  repository's own settings make Claude Code run or send, by name only. Ask
  whether the user wrote them; if not, point to `/secret-guard:guide`
  (untrusted-repos.md). Never open a hook script or helper to "check" it for
  the user: report its path and let them read it.
- **Never quote a value.** When reporting SG401–SG403, repeat the key name, the
  location and the length the audit printed, nothing more, and tell the user to
  rotate a value that was ever committed or pasted.

## References

| Question | File |
|---|---|
| Every SG id: severity, what it probes, the fix, the doc behind it | [checks.md](references/checks.md) |

## Scripts

| Command | Does | Exit codes |
|---|---|---|
| `scripts/audit.py [PROJECT_DIR] [--json] [--home DIR] [--managed-dir DIR] [--no-selftest] [--from-skill]` | every check above, read-only; names, keys and shapes only | 0 clean, 1 findings, 2 unusable target, 3 inconclusive |

## Completion checklist

- [ ] The audit was run and its summary line and findings were shown, not paraphrased from memory.
- [ ] No secret file was opened and no value was quoted, asked for or "verified".
- [ ] Skipped and inconclusive checks were reported as such, not as passes.
- [ ] Fixes were grouped by who applies them (project, user, managed, shell).
- [ ] The user chose what to fix through `AskUserQuestion` before handing off to setup.
- [ ] After any change, the audit was re-run and the moved ids were shown.
