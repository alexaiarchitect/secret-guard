# Runtime injection: let the program receive the secret, not Claude

When an application needs secrets at run time, the safest arrangement is that a launcher puts them into that one
process's environment as it starts, and they never pass through a file Claude reads, a command line or output.
Three common shapes:

| Shape | Example | Where the values live |
|---|---|---|
| a secrets-manager launcher | `op run -- npm start`, `doppler run -- npm start` | the manager's vault; a local file, if any, holds only references |
| a runtime that reads an env file itself | `node --env-file=.env app.js`, `docker run --env-file .env image`, `docker compose` with `env_file:` | a local `.env` that Claude never opens |
| a keychain wrapper | `with-gh-token gh api user` | the OS keychain (`macos-keychain.md`, `linux-libsecret.md`) |

The tools named here are examples of the pattern, not recommendations of one product. 1Password CLI and Doppler are
not installed on the machine these docs were checked on; their flags come from the official pages listed below.

## Secrets-manager launchers

- **1Password CLI.** `op run -- <command>` resolves secret references and passes them to the command as environment
  variables. A reference looks like `op://vault/item/field`; it can sit in an exported variable or in a file passed
  with `--env-file`, for example a committed `app.env` whose lines read `DB_PASSWORD=op://app-dev/db/password`. Such
  a file holds references, not values, so it is safe to commit and for Claude to read. By default `op run` masks
  secrets that appear on stdout and stderr; `--no-masking` turns that off.
- **Doppler CLI.** After `doppler login` and `doppler setup` in the project (both in your own terminal),
  `doppler run -- <command>` injects the project's secrets into the command's environment. `doppler run
  --command="..."` runs a shell string instead.
- Others (cloud secret managers, Vault agents, `aws-vault exec`) follow the same shape: a launcher, then `--`, then
  the program.

The hook looks through the launchers it knows (`op run`, `doppler run`, `aws-vault exec`, `dotenv run`, `dotenvx run`,
`direnv exec`, `chamber exec`, `infisical run`, `teller run`, `envconsul`, `summon`, `sops exec-env`) and checks the
command after `--` (or the `--command=` string) with the same rules as any other: `op run -- npm start` is allowed,
while `op run -- env`, `doppler run -- printenv` and `doppler run --command='echo $NAME'` are denied. It also denies
the commands that print a stored secret (`op read`, `op inject`, `op item get --reveal`, `doppler secrets ...`,
`vault read`, `vault kv get`, `chamber read`, `infisical secrets`, among others).

A launcher it does not know (for example `berglas exec -- env`), or your own wrapper script, is not looked through.
Never ask Claude to run a launcher around a command that prints its environment or a variable; run the real program.
In a session that starts under a launcher (for example `op run -- claude`), list the injected names in the sandbox
with `/secret-guard:setup --target user --env-var NAME` (deny) or `--env-var NAME:mask:host` (mask), so sandboxed
commands do not see them.

## Runtimes that read an env file themselves

`node --env-file=.env app.js` (Node.js 20.6 and later) and `docker run --env-file .env image` load the file inside the
program, so the values never appear in Claude's context, and the hook allows both (its deny reason suggests them).
It also allows `npx dotenv-cli -e .env -- <command>` and `kubectl create secret generic <name> --from-env-file=.env`
(without `--dry-run` or `-o`, which would print the secret), which hand the file to a program without printing it.
The file still exists on disk, so keep the `Read` deny rules for `.env` and `.env.*` and keep it out of git. This is
the weakest of the three shapes: a script Claude writes can still open the file, which only the sandbox stops.

## Templates Claude may read

Keep a committed `.env.example` (or `.sample`, `.template`) with every variable name and an empty or placeholder
value. The hook and the audit treat these names as templates, not secrets. Note that setup's `Read(./.env.*)` deny
rule also covers `.env.example`, for the Read tool and for `cat`, and an allow rule cannot carve an exception out of a
deny rule. If Claude should see the variable names, also list them where no rule matches, such as the README, or
let Claude find them in the code that reads them.

## In `.mcp.json`

MCP server configurations take `${VAR}` references instead of literal tokens; see `mcp-config.md`.

## In cloud sessions

An Anthropic-hosted cloud environment's environment variables can be read by anyone who uses the environment. For an
API key, store a network secret instead: the agent proxy adds it to requests for the hosts you list after they leave
the session's VM, so the key never enters the session.

Sources: https://code.claude.com/docs/en/cloud-environments ("Add network secrets", 2026-12-05);
https://developer.1password.com/docs/cli/reference/commands/run/ (now served at
https://www.1password.dev/cli/reference/commands/run); https://docs.doppler.com/docs/cli;
https://nodejs.org/api/cli.html (`--env-file`); https://docs.docker.com/reference/cli/docker/container/run/
(`--env-file`); tests/hook_cases/must_pass.tsv (`b_op_run`, `b_doppler_run`), known_gaps.tsv and hooks/patterns/env-dump.txt in this
plugin; templates/README.md (why `.env.example` is denied for the Read tool).
