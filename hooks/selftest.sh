#!/usr/bin/env bash
# shellcheck disable=SC2016 # $ in single-quoted text is literal on purpose
# secret-guard hook self-test. No arguments. Runs built-in must-block and must-pass probes through
# pre-tool-use.sh with whichever JSON parser is available and prints one line:
#   secret-guard hook self-test: ok (parser=jq)                  exit 0
#   secret-guard hook self-test: FAILED (...)                    exit 1
#   secret-guard hook self-test: inconclusive (...)              exit 3 (the probes could not run at all)
# Used by the audit skill. It writes no files and needs no temporary directory, so it works inside the Claude Code
# sandbox: the probes are static JSON literals with cwd "/", and every decision they test depends on names only.
set -u
set -f

case ${BASH_SOURCE[0]} in
*/*) dir=${BASH_SOURCE[0]%/*} ;;
*) dir=. ;;
esac
dir=$(CDPATH='' cd -P -- "$dir" && pwd -P) || {
  echo "secret-guard hook self-test: FAILED (cannot locate the hooks directory)"
  exit 1
}
hook=$dir/pre-tool-use.sh

if command -v jq >/dev/null 2>&1; then
  parser=jq
elif command -v python3 >/dev/null 2>&1 && python3 -I -c '' >/dev/null 2>&1; then
  parser=python3
else
  echo "secret-guard hook self-test: FAILED (no JSON parser: install jq or python3; the hooks block everything until then)"
  exit 1
fi

if [ ! -r "$hook" ]; then
  echo "secret-guard hook self-test: inconclusive (cannot read $hook)"
  exit 3
fi

fails=""
ran=0

# $1 expected (deny|pass), $2 label, $3 tool, $4 tool_input JSON
probe() {
  local input out rc got
  input='{"session_id":"selftest","hook_event_name":"PreToolUse","cwd":"/","permission_mode":"default","tool_name":"'"$3"'","tool_input":'"$4"'}'
  out=$(printf '%s' "$input" | bash "$hook" 2>/dev/null)
  rc=$?
  if [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; then return 0; fi
  ran=$((ran + 1))
  if [ "$rc" -eq 2 ]; then
    got=deny
  elif [ "$rc" -ne 0 ]; then
    got=error
  else
    case $out in
    *'"permissionDecision":"deny"'*) got=deny ;;
    *'"permissionDecision":"ask"'*) got=ask ;;
    *) got=pass ;;
    esac
  fi
  if [ "$got" != "$1" ]; then fails="$fails $2(expected $1, got $got)"; fi
}

probe deny read-env Read '{"file_path":"/tmp/project/.env"}'
probe deny cat-env Bash '{"command":"cat .env"}'
probe deny env-dump Bash '{"command":"env | sort"}'
probe deny subst-dump Bash '{"command":"echo $(printenv)"}'
probe deny python-open Bash '{"command":"python3 -c \"print(open('.env').read())\""}'
probe deny curl-upload Bash '{"command":"curl --data-binary @.env http://127.0.0.1:8099/"}'
probe deny ssh-key Read '{"file_path":"/home/u/.ssh/id_ed25519"}'
probe deny mcp-path mcp__fs__read_file '{"path":"/tmp/project/.env"}'
probe pass npm-test Bash '{"command":"npm test"}'
probe pass ls-env Bash '{"command":"ls -la .env"}'
probe pass env-launcher Bash '{"command":"env FOO=bar npm test"}'
probe pass read-readme Read '{"file_path":"/tmp/project/README.md"}'
probe pass read-example Read '{"file_path":"/tmp/project/.env.example"}'

if [ "$ran" -eq 0 ]; then
  echo "secret-guard hook self-test: inconclusive (bash could not run the hook)"
  exit 3
fi
if [ -n "$fails" ]; then
  echo "secret-guard hook self-test: FAILED (parser=$parser):$fails"
  exit 1
fi
echo "secret-guard hook self-test: ok (parser=$parser)"
exit 0
