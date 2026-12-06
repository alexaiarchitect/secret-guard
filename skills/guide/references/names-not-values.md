# Names, not values: working with Claude around secrets

The rule: Claude may know that a secret exists, what it is called, where it is stored and whether it is set. It never
needs the value. Every value that enters a session is written in plain text to the transcript on disk
(`~/.claude/projects/<project>/<session>.jsonl`) and sent to the model as part of the conversation.

## How to ask

| Instead of | Ask for | Why it works |
|---|---|---|
| "What's in my `.env`?" | "Which variable names does the app read?" (Claude reads the code, or `.env.example`) | names come from code and templates, not from the file with values |
| "Print `GITHUB_TOKEN` so I can check it" | "Check that `GITHUB_TOKEN` is set" | a presence check prints `set` or nothing |
| "Is my token the right one?" | "Call the API with `$GITHUB_TOKEN` and show the status code" | the program uses the value; only its result is shown |
| "Here is my key: ..." | "My key is in the keychain under service `stripe-key`" | the name and location are enough to write a wrapper |
| "Debug why auth fails, look at the env" | "Show the length of `API_KEY` and which of `API_KEY`, `API_URL` are set" | lengths and presence diagnose most auth failures |

## Safe diagnostics

These print a word or a number, never the value. They are in the hook's must-pass table, so the hook allows them.

```bash
test -n "${GITHUB_TOKEN:+x}" && echo set || echo unset   # presence
echo ${#GITHUB_TOKEN}                                    # length only
gh api user --jq .login                                  # the program uses the token; only the login is shown
```

`${NAME:+x}` expands to `x` when `NAME` is set and non-empty, so the test never expands the value itself. The third
line lets the program that needs the token use it and prints only a harmless result. (A `curl` call that prints only
the status code works the same way, but the deny rules `/secret-guard:setup` writes deny `curl` in Claude's
sessions.) For several names, repeat the presence check per name; do not list the environment.

## What the hook blocks, and what to do instead

The PreToolUse hook denies these calls and tells Claude why. The quoted text is the start of the real reason.

| Blocked | Reason the hook gives (start) | Do instead |
|---|---|---|
| reading `.env`, `.env.*`, `.envrc`, `*.pem`, `*.key`, a top-level `secrets/` or `.secrets/`, `~/.aws`, `~/.ssh`, `~/.kube`, `~/.config/gcloud`, `~/.config/gh/hosts.yml`, `~/.netrc`, `~/.npmrc`, `credentials.json` and the rest of `hooks/patterns/paths.txt`, with any tool, also through shell variables, `for` loops, quoted paths with spaces and file symlinks | "it would expose .env, which holds secrets. Refer to a secret by its environment variable NAME instead" | find variable names in the code; let the program load the file: `node --env-file=.env app.js`, `docker run --env-file .env image`, `npx dotenv-cli -e .env -- npm start`, `kubectl create secret generic app --from-env-file=.env` (without `--dry-run` or `-o`) |
| writing a secret file (`echo X=1 > .env`, the Write tool on `.env`) | "secret-guard does not let Claude write secret files such as .env. Ask the user to add the value themselves, or write a placeholder to a template such as .env.example instead." | the user adds the value; Claude edits `.env.example` |
| `env`, `printenv`, `export -p`, `set`, `declare -x`, also inside `$(...)` or backticks | "would print environment variable values. Refer to a variable by its NAME instead" | the presence check or `echo ${#NAME}` above |
| `echo $TOKEN`, `printf "$API_KEY"` and other printing of a secret-named variable | "would print the value of GITHUB_TOKEN. Use the variable inside the command that needs it" | use it inside the command: `curl -H "Authorization: Bearer $GITHUB_TOKEN" ...` |
| `security find-generic-password -w`, `secret-tool lookup` or `search`, `gh auth token`, `op read`, `gcloud auth print-access-token`, `aws configure export-credentials`, `gcloud secrets versions access`, `az keyvault secret show`, `kubectl get secret -o yaml` and other secret printers listed in `hooks/patterns/env-dump.txt` | "prints a stored secret. Let the tool inject it at run time instead" | `op run -- cmd`, `doppler run -- cmd`, a keychain wrapper, or pipe into `--password-stdin`. A printer whose output goes to `/dev/null` or straight into a consuming command (`$(...)` inside `curl -H`, `--password-stdin`) is allowed |
| a dump or a variable print behind a launcher: `op run -- env`, `doppler run -- printenv`, `aws-vault exec dev -- env`, `doppler run --command='echo $NAME'` | the reason for the command behind the launcher, such as "would print environment variable values" | launch the real program: `op run -- npm start` is allowed |
| `python3 -c` / `node -e` code that reads `os.environ` or `process.env` | "inline python3 code reads environment variables, and any interpreter one-liner that does so is blocked. Use these shell forms instead" | the shell presence check or `echo ${#NAME}` |
| a secret file name piped or fed to `xargs`: `echo .env \| xargs cat`, `ls -a \| xargs cat` | "a secret file name (.env) reaches xargs on stdin, so "xargs cat" would read it" | name the non-secret files you need |
| a recursive `grep` or `rg`, or `find ... -exec`, over a folder holding `.env` | "\"grep -r\" would also search .env. Run instead: `grep --exclude=.env -r KEY .`" (a sweep gets a ready-to-run command with the needed exclusions) | run the suggested command, or search `src/`, or `git grep NAME` |
| any command that names a secret file as data and also runs a reader, interpreter, shell or `xargs`, such as `grep -q NAME .env` | "a secret file name (.env) appears in a command that also reads files or runs a command taken from a variable" | `test -f .env` to check the file exists; `grep -q '^NAME=' .env` (one anchored name followed by `=`, one file) to check the file defines a name; `test -n "${NAME:+x}"` to check a variable |
| edits to `.claude/settings*.json` or managed settings | asks for approval instead of denying | approve only if no deny rule, sandbox entry or hook is removed |

The Grep tool is not denied but rewritten: the hook adds an exclusion `glob` for secret files and tells Claude so,
and after the search the PostToolUse hook withholds any result line from a secret file. A Grep call with a `type`
filter is rewritten the same way when a secret file of that type is in reach. Certificate and public-key names
(`*.pub`, `ca.crt`, `fullchain.pem`, `public.key` and the other names in `hooks/patterns/paths.txt`, unless under
`private/`) are not treated as secrets, and neither are certificate-inspecting `openssl` subcommands such as `openssl
x509`; key generation without `-out` or `-keyout` is denied. A private key saved under a public-looking name is not
protected by the hook. The PostToolUse hook also checks what was written: a file write that leaves a
credential-shaped value in a file is reported back to Claude with the line number and pattern name, and
credential-shaped text in Bash output is replaced by `[REDACTED:<pattern>:<N> chars]` before Claude sees it. The
UserPromptSubmit hook stops a prompt that contains a recognisable token (by default; the `prompt_check` option can
set it to warn or off).

## Things that are allowed but still leak

The hook is text matching. These pass it and can still put a value in the transcript, so do not ask Claude to run
them in a session that holds real credentials:

- a launcher the hook does not know, or your own wrapper script, followed by a dump (`with-gh-token printenv`): the
  hook looks through `op run`, `doppler run`, `aws-vault exec`, `dotenv run`, `direnv exec` and the others listed in
  `hooks/patterns/env-dump.txt`, not through scripts;
- a secret-manager CLI that is not on the printer list, or a printed secret written to an ordinarily named file in
  one call and read back in a later one (within a single command the hook follows it);
- `git log -p` or `git show` on a commit that added a secret, and a token in a remote URL that is not in the
  `user:password@host` form the output redaction recognises;
- `set -x` before a command that uses a token whose variable name does not look secret (xtrace prints the expanded
  value; the hook denies `set -x`, `bash -x` and `sh -x` only next to a secret-looking variable name);
- a script or `make` target that prints the environment.

The sandbox with `credentials.envVars` deny or mask entries, set up by `/secret-guard:setup --target user`, is what
holds against these. `docs/limits.md` lists every known gap and the control that covers it.

## When the user pastes a value anyway

Do not repeat it, quote it, store it in a file or echo it back. Say that it is now in the local prompt history and
transcript, recommend rotating it, and continue with the name only (see `incident-response.md`).

Sources: hooks/pre-tool-use.sh, hooks/post-tool-use.sh and hooks/user-prompt-submit.sh deny reasons and
tests/hook_cases/must_pass.tsv in this plugin; https://code.claude.com/docs/en/claude-directory (plaintext transcripts);
https://code.claude.com/docs/en/permissions; https://code.claude.com/docs/en/sandboxing (credentials entries); checked
with Claude Code 2.1.332 on 2026-11-30.
