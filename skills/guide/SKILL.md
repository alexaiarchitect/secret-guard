---
name: guide
description: >-
  Teaches the names-not-values habit for secrets in Claude Code: asking
  without exposing a value (presence and length checks), what the
  secret-guard hook blocks and what to do instead, and keeping a token out of
  files and output with macOS Keychain or Linux secret-tool wrappers,
  short-lived cloud logins (aws sso login, gcloud auth, az login), GitHub
  Actions OIDC, runtime injection (op run, doppler run, --env-file), ${VAR}
  references in .mcp.json, what a cloned repository, plugin or skill runs
  before trust, and what to do after a secret reached a session. Use when the
  user asks "how should I store this token", "how do I give Claude my API
  key", "why was my command blocked", "how do I use secrets in CI", "I pasted
  a key, what now", "is it safe to run claude -p on this repo", or wants a
  token available without putting it in .env. Don't use to change settings
  (use /secret-guard:setup), to check what is configured (use
  /secret-guard:audit), or to read, print, test or "verify" a secret's value.
argument-hint: "[topic: keychain | libsecret | cloud | ci | injection | mcp | untrusted | blocked | leaked]"
allowed-tools: Read, Grep, Glob, AskUserQuestion
license: Apache-2.0
---

# Guide: names, not values

**The best secret is one Claude never sees; if a token must be local, Claude sees
only its name.** Everything in this skill serves that sentence. A value that
enters a session is written in plain text to the transcript on disk and sent to
the model, and only rotating it undoes that.

## Hard rules

- Never print, echo, read, `cat`, `grep`, `source`, decode or "verify" a secret
  value, and never ask the user to paste one. This includes `.env` files, key
  files, keychain items, `secret-tool lookup`, `op read`, `printenv` and
  launchers around them (`doppler run -- printenv`).
- Talk about secrets by variable **name**, keychain service name, profile name
  or file path. To check a variable, use only:
  `test -n "${NAME:+x}" && echo set || echo unset` (presence) and
  `echo ${#NAME}` (length).
- Commands that take a value (`security add-generic-password ... -w`,
  `secret-tool store`, `aws sso login`, `doppler login`) are run by the user in
  their own terminal, not by Claude and not with Claude Code's `!` prefix,
  whose output enters the session.
- If a value appears in the conversation anyway, do not repeat it; switch to
  [incident-response.md](references/incident-response.md).
- Writing a wrapper script, a workflow file or an `.mcp.json` entry is fine:
  they hold names and references, never values.

## Flow

1. **Find the situation.** If the request does not already say, ask with
   `AskUserQuestion` which of these applies (one question, these options):
   a command was blocked; a token for a CLI or API on this machine; cloud
   credentials; secrets in CI; an app that needs secrets at run time; an MCP
   server that needs a token; a repository, plugin or skill someone else
   wrote; a secret was exposed.
2. **Read the matching reference** from the table below before answering. Do
   not answer from memory: the references hold the checked flags and the hook's
   real behaviour.
3. **Answer with the user's names.** Ask for the variable or service name if
   needed (a name, never a value), substitute it into the reference's commands,
   and say which commands the user runs in their own terminal and which Claude
   may run.
4. **Point to the boundary.** The hook is text matching. If the user's setup
   lacks deny rules or the sandbox, say so and offer `/secret-guard:audit`, then
   `/secret-guard:setup`. For a token Claude's commands will use, suggest a
   sandbox `mask` or `deny` entry for it (`--env-var NAME:mask:host` or
   `--env-var NAME` with setup's `--target user`).
5. **Confirm the habit,** in one line: what Claude will refer to from now on
   (the name) and where the value lives (keychain, manager, login cache).

## Topics

| The user wants | Reference |
|---|---|
| to know why a call was blocked, or how to ask without exposing a value | [names-not-values.md](references/names-not-values.md) |
| a token on macOS for a CLI or script | [macos-keychain.md](references/macos-keychain.md) |
| a token on Linux (desktop; headless caveats) | [linux-libsecret.md](references/linux-libsecret.md) |
| AWS, Google Cloud or Azure access without long-lived keys | [cloud-logins.md](references/cloud-logins.md) |
| cloud deploys from GitHub Actions without stored secrets | [ci-oidc.md](references/ci-oidc.md) |
| an app or command that needs secrets at run time | [runtime-injection.md](references/runtime-injection.md) |
| an MCP server that needs a token, or sending files to a connector | [mcp-config.md](references/mcp-config.md) |
| to open, run `claude -p` on, or install a repository, plugin or skill someone else wrote | [untrusted-repos.md](references/untrusted-repos.md) |
| to recover after a secret reached a session or a commit | [incident-response.md](references/incident-response.md) |

## What the hook blocks, in one table

When a call is denied, the reason starts with `secret-guard blocked this <tool>
call:` and names the safe alternative. Follow it rather than rephrasing the
command to get past the hook: a rephrased command that reads the same secret is
a bypass, not a fix.

| Blocked | Do instead |
|---|---|
| reading `.env`, `.env.*`, `.envrc`, keys, a top-level `secrets/`, `~/.aws`, `~/.ssh` and other credential stores | refer to the variable by name; let the program load the file (`node --env-file=.env`, `docker run --env-file .env`) |
| `env`, `printenv`, `export -p`, `set`, `declare -x`, also in `$(...)` | the presence or length check above |
| `echo $TOKEN` and other printing of a secret-named variable | use it inside the command that needs it |
| `security ... -w`, `secret-tool lookup`, `gh auth token`, `op read`, `aws configure export-credentials` and other secret printers | `op run --`, `doppler run --`, a keychain wrapper, `--password-stdin` |
| a dump behind a known launcher: `op run -- env`, `doppler run -- printenv` | launch the real program: `op run -- npm start` |
| `python3 -c` or `node -e` reading `os.environ` or `process.env` | the shell presence check |
| a recursive `grep`/`rg` or `find -exec` over a folder holding `.env` | the command the deny reason prints ("Run instead: ..."), a narrower path such as `src/`, or `git grep` |
| `grep -q NAME .env` and any reader next to a secret file name | `test -f .env` for the file, `grep -q '^NAME=' .env` for a defined name, `test -n "${NAME:+x}"` for a variable |
| writing a secret file (`echo X=1 > .env`) | the user adds the value; Claude edits `.env.example` |
| a prompt containing a recognisable token | rotate it; mention only the variable name |

Grep tool calls are rewritten rather than denied: the hook excludes secret
files from the search and says so. Edits to `.claude/settings*.json` are not
blocked but ask first: approve only if no deny rule, sandbox entry or hook is
removed.

## Decision rules

- **Short-lived beats stored.** Prefer, in order: no secret (OIDC, SSO login,
  instance identity), a secret injected at run time, a keychain item behind a
  wrapper, and only then a `.env` file a runtime reads itself.
- **The wrapper is only as safe as what it wraps.** Never suggest
  `with-token printenv`, `op run -- env` or `doppler run --command='echo ...'`.
- **Explain the gap honestly.** If the user asks whether the hook alone is
  enough, the answer is no: `docs/limits.md` in the plugin lists what passes it
  and which control covers each gap.
- **Rotate before clean-up.** After an exposure, rotation comes before
  `claude purge` and before rewriting git history.

## Completion checklist

- [ ] The matching reference was read before answering.
- [ ] No secret value was printed, read, requested or repeated; only names, lengths and presence were used.
- [ ] Every command that takes a value was given to the user to run in their own terminal.
- [ ] The answer said where the value lives and what name Claude will use from now on.
- [ ] If deny rules or the sandbox were missing, `/secret-guard:audit` and `/secret-guard:setup` were offered.
- [ ] After an exposure, "rotate first" was the first step given.
