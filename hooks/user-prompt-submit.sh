#!/usr/bin/env bash
# secret-guard UserPromptSubmit hook.
#
# Looks for high-confidence credential shapes (hooks/patterns/credential-shapes.txt) in a submitted prompt, a
# 40-character AWS secret access key on a line that names it, and @-mentions of secret files.
# Plugin option prompt_check (CLAUDE_PLUGIN_OPTION_PROMPT_CHECK):
#   block (default)  reject the prompt with decision "block" and suppressOriginalPrompt, so the block message does
#                    not show the value again. The prompt still lands in local history and the transcript (the
#                    docs say so), hence the advice to rotate.
#   warn             let the prompt through with additionalContext that names the pattern, never the value
#   off              do nothing
# An @-mention of a secret file is blocked in block and warn mode: the file would be attached without a tool call.
# Prints JSON and exits 0 on a block, rather than exit 2, so a decision never depends on stderr text.
# Internal errors block the same way. For a plugin's UserPromptSubmit hook, Claude Code treats exit 2 with blank stdout
# and "No such file" or "can't open" on stderr as a non-blocking error (the plugin may have been removed), so this
# hook never relies on exit 2: any failure (no JSON parser, a missing pattern file, unreadable input, a script error)
# prints {"decision":"block","reason":...} on stdout and exits 0.
# POSIXLY_CORRECT in the environment would start bash in POSIX mode, where process substitution is a syntax error
set +o posix
unset POSIXLY_CORRECT
set -Eeuo pipefail
trap 'exit 2' ERR
SG_DONE=0
SG_FAIL_MSG=""
# The block decision for a failure, written by hand (no parser may be available): the reason is static text plus at
# most a file path, with backslashes, quotes and control characters made safe for JSON.
# shellcheck disable=SC2329 # called from the EXIT trap
sg_prompt_error() {
  local m=${SG_FAIL_MSG:-an internal error stopped the check}
  m=${m%; blocking}
  m=${m//\\/\\\\}
  m=${m//\"/\\\"}
  m=${m//[[:cntrl:]]/ }
  printf '{"decision":"block","reason":"secret-guard could not check this prompt, so it was blocked (fail closed): %s. Your prompt was not sent; it is still in your local prompt history. Fix the cause or disable the plugin, then submit it again."}\n' "$m"
}
# Any exit that is not one of the hook's own decisions is a failure: it becomes a block decision on stdout and exit 0
# (fail closed). bash 3.2 can report status 0 to an EXIT trap after an unbound variable under set -u, so a flag is
# used, not $?.
trap 'if [ "$SG_DONE" != 1 ]; then sg_prompt_error; exit 0; fi' EXIT
sg_exit() {
  SG_DONE=1
  exit "$1"
}
set -f

mode=${CLAUDE_PLUGIN_OPTION_PROMPT_CHECK:-block}
case $mode in
off | OFF | Off)
  cat >/dev/null || true
  sg_exit 0
  ;;
warn | WARN | Warn) mode=warn ;;
*) mode=block ;;
esac

SG_SELF=${BASH_SOURCE[0]}
case $SG_SELF in
*/*) SG_DIR=${SG_SELF%/*} ;;
*) SG_DIR=. ;;
esac
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
. "$SG_DIR/lib/common.sh"

sg_init
sg_parse
sg_load_shapes

# @-mentions of secret files (@.env, @"my dir/.env", @secrets/x#L1-5). Claude Code attaches the file without any tool
# call, so no PreToolUse or PostToolUse hook sees it (verified live on 2.1.341, in -p mode too); blocking the prompt
# is the only stop. This blocks in warn mode too, because a warning cannot keep the attachment out.
mention_hit() {
  local t=$SG_PROMPT m p re='(^|[[:space:]])@("[^"]+"|[^[:space:]"]+)' guard=0
  case $t in *@*) ;; *) return 1 ;; esac
  if [ "${#t}" -gt "$SG_BIG" ]; then
    t=$(printf '%s' "$t" | grep -oE -- "$re" 2>/dev/null | head -n 64 | tr '\n' ' ') || t=""
  fi
  sg_enter_cwd
  sg_load_paths
  sg_load_sweep_names
  while [[ $t =~ $re ]] && [ "$guard" -lt 64 ]; do
    guard=$((guard + 1))
    m=${BASH_REMATCH[0]}
    p=${BASH_REMATCH[2]}
    t=${t#*"$m"}
    p=${p#\"}
    p=${p%\"}
    p=${p%%#*}
    while :; do
      case $p in
      *[.,\;:!?\)\}\'] | *']' | *'`') p=${p%?} ;;
      *) break ;;
      esac
    done
    if [ -z "$p" ]; then continue; fi
    if sg_path_hit "$p" path || { [ -d "$p" ] && sg_path_hit "${p%/}/" path; }; then
      MENTION=$SG_HIT
      return 0
    fi
    if mention_resolve_hit "$p"; then return 0; fi
  done
  return 1
}

# Resolve a mentioned path the way the system opens it (every symlinked folder on the way, chains of links), then
# check each spelling, and compare the file with the secret files nearby (a hard link). Sets MENTION.
mention_resolve_hit() {
  local cur=$1 n=0 dir base phys here=$PWD t
  case $cur in \~/*) cur=${HOME:-/nonexistent}/${cur#\~/} ;; esac
  if [ ! -e "$cur" ] && [ ! -L "$cur" ]; then return 1; fi
  while [ "$n" -lt 16 ]; do
    n=$((n + 1))
    case $cur in
    */*)
      dir=${cur%/*}
      base=${cur##*/}
      if [ -z "$dir" ]; then dir=/; fi
      ;;
    *)
      dir=.
      base=$cur
      ;;
    esac
    phys=""
    if [ -d "$dir" ] && CDPATH='' cd -P -- "$dir" 2>/dev/null; then
      phys=$PWD
      CDPATH='' cd -- "$here" || return 1
    fi
    if [ -z "$phys" ]; then return 1; fi
    cur=${phys%/}/$base
    if sg_path_hit "$cur" path || sg_path_hit "${cur#"$here"/}" path || { [ -d "$cur" ] && sg_path_hit "${cur%/}/" path; }; then
      MENTION="$1 (it resolves to $SG_HIT)"
      return 0
    fi
    if [ -L "$cur" ]; then
      t=$(readlink -- "$cur" 2>/dev/null || true)
      if [ -z "$t" ]; then return 1; fi
      case $t in
      /*) cur=$t ;;
      *) cur=$phys/$t ;;
      esac
      continue
    fi
    break
  done
  if [ "$n" -ge 16 ]; then
    MENTION="$1 (a chain of more than 16 symbolic links)"
    return 0
  fi
  if hardlink_hit "$cur"; then
    MENTION=$SG_HIT
    return 0
  fi
  return 1
}

# A 40-character AWS secret access key has no fixed prefix: it counts only on a line that also says aws ... secret or
# secret_access_key, and only with upper case, lower case and a digit in it. Follows prompt_check like the shapes.
aws_secret_hit() {
  local line tok re='(^|[^A-Za-z0-9/+])([A-Za-z0-9/+]{40})([^A-Za-z0-9/+=]|$)' rest guard
  shopt -s nocasematch
  case $SG_PROMPT in *secret*) ;; *)
    shopt -u nocasematch
    return 1
    ;;
  esac
  shopt -u nocasematch
  while IFS= read -r line; do
    if [ "${#line}" -gt 4096 ]; then continue; fi
    shopt -s nocasematch
    if ! [[ $line =~ aws.*secret|secret_?access_?key ]]; then
      shopt -u nocasematch
      continue
    fi
    shopt -u nocasematch
    rest=$line
    guard=0
    while [[ $rest =~ $re ]] && [ "$guard" -lt 32 ]; do
      guard=$((guard + 1))
      tok=${BASH_REMATCH[2]}
      rest=${rest#*"$tok"}
      if [[ $tok =~ [A-Z] ]] && [[ $tok =~ [a-z] ]] && [[ $tok =~ [0-9] ]]; then return 0; fi
    done
  done <<<"$SG_PROMPT"
  return 1
}

MENTION=""
if mention_hit; then
  out=$(sg_emit_prompt_block "secret-guard: your prompt @-mentions $MENTION, a file that holds secrets, so it was not sent (Claude Code would attach the file's contents). Refer to secrets by environment variable NAME instead; to let a program use the file, have it load it (for example node --env-file=.env app.js). If the file holds no secrets, add it to the secret-guard allowed_paths option.")
  printf '%s\n' "$out"
  sg_exit 0
fi

if ! sg_scan_shapes "$SG_PROMPT"; then
  if aws_secret_hit; then
    SG_SHAPE_HITS="aws-secret-access-key"
  else
    sg_exit 0
  fi
fi

# the decision is built first and printed in one piece, so a failure while building it leaves stdout empty for the
# error block above
if [ "$mode" = warn ]; then
  out=$(sg_emit_context UserPromptSubmit "secret-guard: the user's prompt contains a value shaped like a credential ($SG_SHAPE_HITS). Do not repeat, print, store or commit that value. Refer to it by an environment variable NAME instead, and remind the user to rotate it if it is real, because it is now in the local prompt history and transcript.")
  printf '%s\n' "$out"
  sg_exit 0
fi

out=$(sg_emit_prompt_block "secret-guard: your prompt contains a value shaped like a credential ($SG_SHAPE_HITS), so it was not sent to Claude. It is still in your local prompt history and session transcript: if the value is real, rotate it. To use it, put it in an environment variable or keychain entry (for example export GITHUB_TOKEN in your shell, or a password manager) and mention only the variable NAME in your prompt.")
printf '%s\n' "$out"
sg_exit 0
