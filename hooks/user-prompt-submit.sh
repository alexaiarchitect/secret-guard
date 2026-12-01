#!/usr/bin/env bash
# secret-guard UserPromptSubmit hook.
#
# Looks for high-confidence credential shapes (hooks/patterns/credential-shapes.txt) in a submitted prompt.
# Plugin option prompt_check (CLAUDE_PLUGIN_OPTION_PROMPT_CHECK):
#   block (default)  reject the prompt with decision "block" and suppressOriginalPrompt, so the block message does
#                    not show the value again. The prompt still lands in local history and the transcript (the
#                    docs say so), hence the advice to rotate.
#   warn             let the prompt through with additionalContext that names the pattern, never the value
#   off              do nothing
# Prints JSON and exits 0 on a block, rather than exit 2, so a decision never depends on stderr text.
# POSIXLY_CORRECT in the environment would start bash in POSIX mode, where process substitution is a syntax error
set +o posix
unset POSIXLY_CORRECT
set -Eeuo pipefail
trap 'exit 2' ERR
# Any exit that is not one of the hook's own decisions is a failure and becomes exit 2 (fail closed). bash 3.2 can
# report status 0 to an EXIT trap after an unbound variable under set -u, so a flag is used, not $?.
SG_DONE=0
trap 'if [ "$SG_DONE" != 1 ]; then exit 2; fi' EXIT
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

if ! sg_scan_shapes "$SG_PROMPT"; then sg_exit 0; fi

if [ "$mode" = warn ]; then
  sg_emit_context UserPromptSubmit "secret-guard: the user's prompt contains a value shaped like a credential ($SG_SHAPE_HITS). Do not repeat, print, store or commit that value. Refer to it by an environment variable NAME instead, and remind the user to rotate it if it is real, because it is now in the local prompt history and transcript."
  sg_exit 0
fi

sg_emit_prompt_block "secret-guard: your prompt contains a value shaped like a credential ($SG_SHAPE_HITS), so it was not sent to Claude. It is still in your local prompt history and session transcript: if the value is real, rotate it. To use it, put it in an environment variable or keychain entry (for example export GITHUB_TOKEN in your shell, or a password manager) and mention only the variable NAME in your prompt."
sg_exit 0
