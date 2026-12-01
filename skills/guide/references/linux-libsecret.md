# Linux: libsecret and `secret-tool`

On a Linux desktop, `secret-tool` (package `libsecret-tools` on Debian and Ubuntu, `libsecret` on Fedora and Arch)
stores a value in the Secret Service: GNOME Keyring, KDE Wallet with its Secret Service bridge, or KeePassXC with
Secret Service integration. The pattern is the same as the macOS Keychain: store once, look up inside a wrapper, and
let Claude see only the attribute names.

Not tested here: `secret-tool` is not installed on the machine these docs were checked on. The commands follow the
`secret-tool(1)` manual page (libsecret 0.21.8) linked below.

## 1. Store the value (the user, in their own terminal)

```bash
secret-tool store --label="GitHub token for gh" service gh-token account "$USER"
```

- `--label` is required and is what the password manager shows.
- The pairs after it (`service gh-token`, `account "$USER"`) are attributes. The manual: "Items are uniquely
  identified by a set of attribute keys and values"; storing with the same attributes again updates the item.
- From a terminal, `secret-tool` prompts for the value and accepts one line. It can also read the value from stdin,
  but then the value has to come from somewhere first; prefer the prompt.

As on macOS, run this in a terminal of your own, not through Claude or Claude Code's `!` prefix.

## 2. Check it is there, without the value

```bash
secret-tool lookup service gh-token account "$USER" >/dev/null && echo stored
```

The exit status says whether the item exists, and the value goes to `/dev/null`, so the hook allows Claude to run
this form. Without the redirect, `secret-tool lookup` is denied as a secret printer. Do not use `secret-tool search`
for this check: it prints the item's details, and the hook denies it.

## 3. Use it through a wrapper that never prints it

Save as `~/bin/with-gh-token`, `chmod +x`:

```sh
#!/bin/sh
# Run a command with GITHUB_TOKEN read from the Secret Service. Never prints the value.
set -eu
GITHUB_TOKEN=$(secret-tool lookup service gh-token account "$USER") || {
  echo "with-gh-token: no Secret Service item for service gh-token" >&2
  exit 1
}
export GITHUB_TOKEN
exec "$@"
```

Then `with-gh-token gh api user --jq .login`. `$(...)` strips the trailing newline the manual mentions ("When printing
the password to a terminal or tty, an extra newline will be added"). The same rules as on macOS apply: never wrap a
command that prints its environment (`with-gh-token printenv`), and for a whole session start Claude Code under the
wrapper and mask or deny the variable with `/secret-guard:setup --target user --env-var GITHUB_TOKEN:mask:api.github.com`.

## Headless machines, SSH sessions, containers and WSL

`secret-tool` talks to a Secret Service provider over the D-Bus session bus, and the item's collection must be
unlocked. On a server reached over SSH, in a container, in CI, or in WSL without a desktop session, there is usually
no session bus or no unlocked collection, so `lookup` fails or waits for an unlock prompt nobody sees. Do not work
around that by writing the value to a file. On such machines use what fits instead:

- a short-lived cloud login (`cloud-logins.md`), or the machine's own identity (instance role, workload identity);
- runtime injection from a secrets manager (`runtime-injection.md`);
- in CI, OIDC federation (`ci-oidc.md`), so there is no stored secret at all.

## What the hook blocks here

- `secret-tool lookup ...` and `secret-tool search ...` run by Claude: "prints a stored secret. Let the tool inject it
  at run time instead".
- Allowed: `secret-tool store ...` (it prompts), `secret-tool lookup ... >/dev/null`, and a substitution consumed by
  the command that needs it, such as `GITHUB_TOKEN=$(secret-tool lookup service gh-token account "$USER") gh api user`.
- Not detected: a wrapper script followed by a command that prints the variable (`with-gh-token printenv`), and a
  looked-up value written to an ordinary file and read back.

## Remove it

```bash
secret-tool clear service gh-token account "$USER"
```

Clearing the item does not revoke the token; rotate it at its issuer if it was ever exposed.

Sources: https://manpages.debian.org/testing/libsecret-tools/secret-tool.1.en.html (secret-tool(1), libsecret
0.21.8); https://gnome.pages.gitlab.gnome.org/libsecret/; https://specifications.freedesktop.org/secret-service/latest/;
hooks/patterns/env-dump.txt (`printer` lines) in this plugin; https://code.claude.com/docs/en/sandboxing (mask entries).
