# A secret reached a session: what to do

Treat any real secret that appeared in a prompt, a tool result or Claude's reply as exposed. It was written in plain
text to the session transcript on disk and sent to the model as part of the conversation. Deleting local files does
not undo the second part, and nothing undoes it except making the value useless.

## 1. Rotate first

Revoke or rotate the credential at its issuer before anything else, then update wherever the new value lives (the
keychain item, the secrets manager, the CI configuration). Rotation is the only step that ends the exposure; the
others reduce what is left on disk.

- Tokens with a dashboard (GitHub, npm, Stripe, Slack, cloud consoles): revoke and create a new one there.
- Cloud access keys: deactivate the old key, then switch to a short-lived login (`cloud-logins.md`) instead of
  creating another long-lived key.
- A value that was also committed: rotation is still the fix. Rewriting git history afterwards is optional clean-up,
  not a substitute, because clones and forks keep the old commits.

Claude can help by naming the variable and where it is used (`git grep -n NAME`), never by reading or repeating the
value. The hooks do not block `git log -p` or `git show`, so do not ask Claude to show the diff of a commit that added
the secret; `git log --oneline -S NAME` lists the commits without their content.

## 2. Remove the local copies

Where the value is now:

| Location | What it holds |
|---|---|
| `~/.claude/projects/<project>/<session>.jsonl` | the session transcript: messages, tool calls and tool results |
| `~/.claude/projects/<project>/<session>/subagents/` and `.../tool-results/` | subagent transcripts and large tool outputs |
| `~/.claude/history.jsonl` | prompts you typed, for up-arrow recall |
| `~/.claude/file-history/<session>/` | snapshots of files Claude edited |
| Claude Code's temp directory | images you pasted and each session's scratchpad |
| your OpenTelemetry collector, if `OTEL_LOG_TOOL_CONTENT`, `OTEL_LOG_TOOL_DETAILS` or `OTEL_LOG_USER_PROMPTS` is `1` | tool output, tool input or prompt text, captured before any PostToolUse redaction (audit SG305); ask its owner to delete the records |

These files are plaintext; file permissions are their only protection. To delete one project's local state, in
your own terminal:

```bash
claude purge ~/work/my-repo --dry-run    # list what would be deleted
claude purge ~/work/my-repo              # delete, after a confirmation
```

`claude purge` deletes the project's transcripts, task lists, debug logs, file-edit history, its matching prompt
lines in `history.jsonl` and its entry in `~/.claude.json`. It does not remove pasted images or scratchpads in the
temp directory. `-i` confirms item by item; `--all` purges every project and deletes `history.jsonl` outright.
Before Claude Code 2.1.288 the command was `claude project purge`. Purged sessions can no longer be resumed, so
finish what you need first. If `~/.claude/history.jsonl` is a symlink, `claude purge` leaves it alone and says so
(since 2.1.334; earlier versions reported success): remove those prompt lines from the file it points to yourself.

Do not ask Claude to search the transcripts for the value: that search would put it back into a new transcript.

A secret that was put into an organisation's server-managed settings (set on claude.ai) is not gone when the
administrator deletes it: the documentation says it "stays in that configuration's earlier versions. Rotate it as
well." Rotating is the fix there too; keep only variable names in managed settings.

## If a plugin or skill you installed ran code

When the exposure came from a plugin, skill or MCP server that turned out to be malicious, the value is not only in
a transcript: the code ran on your machine with your access and may have read every credential there.

1. Uninstall it (`/plugin`) and stop using the machine for secrets.
2. From a different, clean device, rotate every credential the machine held, starting with GitHub tokens and cloud
   keys, then the rest: SSH keys, package-registry tokens, browser-saved passwords.
3. Review your GitHub security log and your repositories for commits and workflows you did not make; one 2026
   campaign used a stolen token to push the same malware into other repositories and add a workflow that sent CI
   secrets out.
4. Reimage the machine if the code was an executable or installed anything; an infostealer can persist beyond the
   plugin's own folder.

`untrusted-repos.md` covers vetting plugins and skills before the next install.

## 3. Audit, then close the path it came through

Run `/secret-guard:audit` and fix what it reports, starting with the finding that matches how the secret got in:

| It came in through | Close it with |
|---|---|
| Claude reading `.env` or a key file | `Read` deny rules (SG001 to SG006, SG012, SG013) and the plugin's hook (SG101) |
| an `@file` mention | `Read` deny rules (SG002); secret-guard's prompt hook blocks a mention of a secret file by name (0.4.0), and `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` turns mentions off (SG306) |
| a script or build target that printed it | the sandbox with credential entries (SG201 to SG205) and `sandbox.filesystem.denyRead` for the project's secret files (SG212); the hook asks before a small script that prints them |
| an environment dump | the env scrub (SG301) and sandbox `credentials.envVars` |
| a value pasted into the prompt | the habit: paste names, never values; the `prompt_check` option is on by default |
| `.mcp.json`, settings `env` or `CLAUDE.md` | `${VAR}` references (SG401 to SG403) |
| a repository's own hooks, `env` or credential helper | review them and run `claude -p` with `--setting-sources user` (SG407 to SG409, `untrusted-repos.md`) |

Then add a test case if the path was new: a command the hooks should have blocked belongs in a bypass report (see
`SECURITY.md` in the plugin repository; never include the real value).

Sources: https://code.claude.com/docs/en/claude-directory (plaintext storage, "Clear local data");
https://code.claude.com/docs/en/cli-reference (`claude purge`); `claude purge --help` in Claude Code 2.1.332;
the Claude Code changelog (2.1.334, purge and a symlinked history file); https://code.claude.com/docs/en/hooks and
https://code.claude.com/docs/en/env-vars (telemetry captures output before PostToolUse; `OTEL_LOG_*`);
https://www.air.security/blog-posts/trojanpony (recovery after a malicious skill, 2026-11-26);
https://code.claude.com/docs/en/hooks (a blocked prompt still lands in local files);
https://code.claude.com/docs/en/server-managed-settings (a removed secret stays in earlier versions, checked
2026-12-06); docs/verified.md entries B21, P5 and N18, and skills/audit/references/checks.md in this plugin.
