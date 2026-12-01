#!/usr/bin/env bash
# PreToolUse guard: exit 2 = block, stderr goes back to Claude
set -euo pipefail
trap 'exit 2' ERR # fail CLOSED
in=$(cat)
p=$(jq -r '.tool_input.file_path // .tool_input.path // .tool_input.pattern // ""' <<<"$in")
c=$(jq -r '.tool_input.command // ""' <<<"$in")
S='(^|[/ ="'"'"'(@])(\.env(\.[^ /]*)?|secrets/|[^ ]*\.(pem|key)( |$)|id_(rsa|ed25519)|\.aws/|\.ssh/|\.kube/)'
E='(^|[;&| ])(env|printenv)( |;|$)|/proc/[^ ]*/environ'
if printf '%s\n%s\n' "$p" "$c" | grep -Eq "$S" || grep -Eq "$E" <<<"$c"; then
  echo "BLOCKED by block-secrets.sh: use the variable NAME, not the value" >&2
  exit 2
fi
exit 0
