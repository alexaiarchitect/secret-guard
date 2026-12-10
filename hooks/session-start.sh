#!/usr/bin/env bash
# shellcheck disable=SC2016 # $ in single-quoted text is literal on purpose
# secret-guard SessionStart hook: one short block of context for Claude. Never blocks and never fails the
# session: on any error it exits 0 silently (hooks.json sets onFailure "continue" for this handler only).
# Prints plain text, which Claude Code adds to Claude's context on SessionStart, so it needs no JSON parser.
# It inspects settings files for permission RULE strings only (deny entries mentioning .env), never values.
set -u
trap 'exit 0' ERR
set -f

cat >/dev/null 2>&1 || true

# prune the session taint store (pre-tool-use.sh): files of sessions older than 7 days
case ${CLAUDE_PLUGIN_DATA:-} in
/?*)
  if [ -d "$CLAUDE_PLUGIN_DATA/taint" ] && [ ! -L "$CLAUDE_PLUGIN_DATA/taint" ]; then
    find "$CLAUDE_PLUGIN_DATA/taint" -maxdepth 1 -type f -mtime +7 -exec rm -f -- {} + 2>/dev/null || true
  fi
  ;;
esac

has_env_deny() {
  local f=$1
  [ -r "$f" ] || return 1
  if command -v jq >/dev/null 2>&1; then
    jq -e '[.permissions.deny[]? | strings | select(test("\\.env"))] | length > 0' "$f" >/dev/null 2>&1
    return $?
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
r=((d.get("permissions") or {}).get("deny") or [])
sys.exit(0 if any(isinstance(x,str) and ".env" in x for x in r) else 1)' "$f" >/dev/null 2>&1
    return $?
  fi
  grep -q '"deny"' "$f" 2>/dev/null && grep -q 'Read([^)]*\.env' "$f" 2>/dev/null
}

proj=${CLAUDE_PROJECT_DIR:-$PWD}
guarded=0
for f in "$proj/.claude/settings.json" "$proj/.claude/settings.local.json" "${HOME:-/nonexistent}/.claude/settings.json" \
  "/Library/Application Support/ClaudeCode/managed-settings.json" "/etc/claude-code/managed-settings.json"; do
  if has_env_deny "$f"; then
    guarded=1
    break
  fi
done

msg='secret-guard is active. Handle secrets by NAME, never by value: do not read .env, key or credential files, and do not print environment variables or stored secrets. To check a variable is set, run: test -n "${NAME:+x}" && echo set. Let programs load secrets themselves (node --env-file=.env, docker run --env-file .env, op run -- cmd).'
if [ "$guarded" -eq 0 ]; then
  msg="$msg No permission deny rule for .env was found, so @-file mentions of secret files are not blocked: suggest the user run /secret-guard:audit."
fi
printf '%s\n' "$msg"
exit 0
