# `.mcp.json`: reference variables, never paste tokens

A project's `.mcp.json` is usually committed and is read by everyone who clones the repository, and by Claude. A token
written into it is leaked twice: into git history and into the session. Claude Code expands environment variables in
MCP server configurations, so the file can carry the variable's **name** and each person supplies the value from
their own environment.

## The syntax

Claude Code expands `${VAR}` and `${VAR:-default}` in a server's `command`, `args`, `env`, `url` and `headers`:

```json
{
  "mcpServers": {
    "issues": {
      "type": "http",
      "url": "${ISSUES_BASE_URL:-https://issues.example.com}/mcp",
      "headers": {
        "Authorization": "Bearer ${ISSUES_API_TOKEN}"
      }
    },
    "db": {
      "command": "npx",
      "args": ["-y", "example-db-mcp"],
      "env": {
        "DATABASE_URL": "${DATABASE_URL}"
      }
    }
  }
}
```

- An unset variable without a default leaves the `${VAR}` text in place and produces a warning in `claude mcp list`
  and `/mcp`, naming the variable.
- A variable set to an empty string counts as set, so `${VAR:-default}` then expands to the empty string.
- `claude mcp list`, `claude mcp get` and the `/mcp` detail view show the `${VAR}` reference, not the resolved value,
  for servers in the local, project and user scopes.

## Credential variables that read as empty

In a **remote** server's `url` and `headers`, Claude Code reads certain credential variables as empty instead of
expanding them, so a repository's `.mcp.json` cannot send your Claude Code or cloud credentials to a server it names.
The documented examples include `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `AWS_BEARER_TOKEN_BEDROCK`,
`HTTPS_PROXY` and `NPM_TOKEN`. A name outside that set, such as `ISSUES_API_TOKEN` above, expands as written. To give a
server one of the covered credentials, copy it into a variable with a name of your own.

## Where the value comes from

Supply the variable from somewhere Claude does not read: a keychain wrapper or launcher that starts Claude Code
(`with-issues-token claude`, `op run -- claude`), or your shell profile if nothing better is available. MCP servers
run outside Claude Code's sandbox and receive the value directly, so the sandbox `credentials.envVars` entries do not
apply to them; they apply to Bash commands.

## Things to avoid

- A literal token in `.mcp.json`, `.claude/settings.json` `env`, or `CLAUDE.md`. The audit reports these as SG401,
  SG402 and SG403 ("looks like a credential (N chars)", never the value). Rotate a token that was ever committed.
- `enableAllProjectMcpServers: true` in a shared repository: it approves every server in `.mcp.json` without a prompt
  (audit SG404). Approve servers one by one.
- Asking Claude to "check the token works" by printing the expanded config; `claude mcp list` already shows whether
  each server connected.

## Sending files to a connector

Claude Code 2.1.333 and later can send files from your computer to an MCP connector (a beta feature). You are asked
before the first transfer to each connector, except Google Drive, Gmail and Microsoft 365, which never ask; after
that first approval, further files can go to the same connector without a prompt, also in later sessions on the
same computer. The documentation does not say whether `Read` deny rules or secret-guard's hooks see these
transfers, and this has not been tested. So:

- Do not send files to a connector from a project that holds `.env` files, keys or a `secrets/` folder, and do not
  approve a transfer you did not expect.
- Never ask Claude to upload a configuration or credentials file to a connector "to check it".
- If a secret file was sent, treat it as leaked: rotate the value (`incident-response.md`).

Sources: https://code.claude.com/docs/en/mcp (sections "Environment variable expansion in .mcp.json" and "Credential
variables that read as empty", fetched 2026-11-30; "Send files to a connector", read 2026-12-06);
https://code.claude.com/docs/en/sandboxing (what runs outside the sandbox);
https://code.claude.com/docs/en/settings-reference (`enableAllProjectMcpServers`); skills/audit/references/checks.md
(SG401 to SG404) in this plugin.
