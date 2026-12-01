# macOS Keychain: store a token once, use it by name

Keep a long-lived token (a GitHub, npm or API token that has no short-lived login) in the login keychain instead of a
`.env` file or a shell profile. Claude then only ever sees the item's service name.

Tested on 2026-11-30 on macOS (Darwin 25.6, Apple silicon) with `/usr/bin/security`, in a throwaway keychain with a
placeholder value: store, update with `-U`, the metadata check, the wrapper and delete all behaved as shown. The
interactive prompt of `-w` was not tested (it needs a terminal); it is documented by `security help
add-generic-password`.

## 1. Store the value (the user, in their own terminal)

```bash
security add-generic-password -a "$USER" -s gh-token -l "GitHub token for gh" -w
```

- `-a` account and `-s` service are required; together they identify the item. `-l` is the label shown in Keychain
  Access.
- `-w` as the **last** option makes `security` prompt for the value. `security help add-generic-password` says: "Use
  of the -p or -w options is insecure. Specify -w as the last option to be prompted." A value typed after `-w` lands
  in shell history and is visible in the process list.
- To replace an existing value, add `-U` ("Update item if it already exists"):
  `security add-generic-password -U -a "$USER" -s gh-token -w`.

Run this in a terminal window of your own, not through Claude and not with Claude Code's `!` prefix: the output of a
`!` command is added to the conversation. Claude must never be asked to type the value.

## 2. Check it is there, without the value

```bash
security find-generic-password -a "$USER" -s gh-token >/dev/null && echo stored
```

Without `-w` or `-g`, `find-generic-password` prints only the item's attributes, so the hook allows this call.

## 3. Use it through a wrapper that never prints it

Save as `~/bin/with-gh-token` (any directory on `PATH`) and `chmod +x` it. Claude may write this file for you: it
contains the item's name, not the value.

```sh
#!/bin/sh
# Run a command with GITHUB_TOKEN read from the login keychain. Never prints the value.
set -eu
GITHUB_TOKEN=$(security find-generic-password -a "$USER" -s gh-token -w) || {
  echo "with-gh-token: no keychain item for service gh-token" >&2
  exit 1
}
export GITHUB_TOKEN
exec "$@"
```

Then `with-gh-token gh api user --jq .login`. The value goes from the keychain into the environment of the one command
that needs it; it is never on a command line and never in output, as long as that command does not print it.

Two ways to combine this with Claude Code:

- **Per command.** Claude runs `with-gh-token <command>`. The hook allows it: it sees a script, not a secret printer.
  The hook does not look inside the wrapper, so never run `with-gh-token printenv` or `with-gh-token env`. Inside
  Claude Code's sandbox the keychain may not be reachable; if the wrapper fails there, use the second way.
- **Per session.** Start Claude Code under the wrapper: `with-gh-token claude`. Every command Claude runs then
  inherits `GITHUB_TOKEN`, so pair it with a sandbox entry that hides or masks it:
  `/secret-guard:setup` with `--target user --env-var GITHUB_TOKEN:mask:api.github.com` (sandboxed commands see a
  placeholder; the sandbox proxy substitutes the real value only for requests to that host) or
  `--env-var GITHUB_TOKEN` (deny: the variable is removed from sandboxed commands).

## What the hook blocks here

- `security find-generic-password ... -w` and `... -g`, `security find-internet-password ... -g`, and `security
  dump-keychain -d` run by Claude: "prints a stored secret. Let the tool inject it at run time instead".
- Allowed: `security add-generic-password ... -w` (it prompts; nothing is printed) and `security
  find-generic-password` without `-w`/`-g`.
- A substitution consumed by the command, such as `GITHUB_TOKEN=$(security find-generic-password -a "$USER" -s
  gh-token -w) gh api user`, is also allowed, because the value goes straight into `gh`. The wrapper is easier to
  read and to approve once.

## Remove it

```bash
security delete-generic-password -a "$USER" -s gh-token
```

Rotate the token at its issuer first if it was ever exposed; deleting the keychain item does not revoke it.

Sources: `security help add-generic-password`, `security help find-generic-password` and `man security` on macOS
(Darwin 25.6); https://support.apple.com/guide/keychain-access/welcome/mac; hooks/patterns/env-dump.txt (`printer`
lines) and tests/hook_cases/must_pass.tsv (`b_security_meta`, `b_security_add`) in this plugin;
https://code.claude.com/docs/en/sandboxing (mask entries).
