#!/usr/bin/env bash
# Run the hook case tables (tests/hook_cases/*.tsv) through the hooks exactly as Claude Code would: the full hook
# JSON on stdin, CLAUDE_PLUGIN_ROOT set, cwd = a fixture project with fake secret files. The hooks run from a copy
# of hooks/ made once at the start (a plugin cache holds a copy too), so an edit during a run cannot mix versions.
#
# Usage: tests/run_hook_cases.sh [--parser jq|python|none] [--bash /bin/bash] [--table must_block|must_pass|known_gaps]
#   --parser jq      hide python3 from PATH, so the hooks must use jq
#   --parser python  hide jq from PATH, so the hooks fall back to python3
#   --parser none    hide both: every guarded case must be blocked (fail closed): exit 2 for PreToolUse and
#                    PostToolUse, a block decision for UserPromptSubmit (which never relies on exit 2)
#   (default)        full PATH
#   --bash PATH      bash binary that runs the hooks (default: /bin/bash, bash 3.2 on macOS)
# Exit 0 when every row behaves as its table says; otherwise prints the failing ids and exits 1.
# The runner itself needs jq or python3 on the normal PATH and runs under bash 3.2.
set -u
set -f

ROOT=$(CDPATH='' cd -P -- "$(dirname "$0")/.." && pwd -P)
PARSER=default
HOOK_BASH=/bin/bash
TABLES="must_block must_pass known_gaps"

while [ $# -gt 0 ]; do
  case $1 in
  --parser)
    PARSER=${2-}
    shift 2
    ;;
  --bash)
    HOOK_BASH=${2-}
    shift 2
    ;;
  --table)
    TABLES=${2-}
    shift 2
    ;;
  -h | --help)
    sed -n '2,13p' "$0"
    exit 0
    ;;
  *)
    echo "unknown argument: $1" >&2
    exit 64
    ;;
  esac
done
case $PARSER in
default | jq | python | none) ;;
*)
  echo "--parser must be jq, python or none" >&2
  exit 64
  ;;
esac

if command -v jq >/dev/null 2>&1; then
  TOOL=jq
elif command -v python3 >/dev/null 2>&1; then
  TOOL=python
else
  echo "run_hook_cases.sh needs jq or python3" >&2
  exit 64
fi

# shellcheck source-path=SCRIPTDIR source=fixtures/hooks/fakes.sh
. "$ROOT/tests/fixtures/hooks/fakes.sh"
# shellcheck source-path=SCRIPTDIR source=fixtures/hooks/make_project.sh
. "$ROOT/tests/fixtures/hooks/make_project.sh"

WORK=$(mktemp -d 2>/dev/null || mktemp -d -t sghooks)
trap 'rm -rf "$WORK"' EXIT
PROJ=$WORK/proj
sg_make_project "$PROJ"
PROJ=$(CDPATH='' cd -P -- "$PROJ" && pwd -P)
PLUGIN=$WORK/plugin
mkdir -p "$PLUGIN"
cp -R "$ROOT/hooks" "$PLUGIN/hooks"

# Restricted PATH: symlinks to everything on PATH except the hidden parsers.
RUN_PATH=$PATH
if [ "$PARSER" != default ]; then
  BIN=$WORK/bin
  mkdir -p "$BIN"
  IFS=:
  for d in $PATH; do
    if [ -d "$d" ]; then
      set +f
      ln -s "$d"/* "$BIN"/ 2>/dev/null
      set -f
    fi
  done
  unset IFS
  set +f
  case $PARSER in
  jq) rm -f "$BIN"/python3 "$BIN"/python3.* "$BIN"/python ;;
  python) rm -f "$BIN"/jq ;;
  none) rm -f "$BIN"/jq "$BIN"/python3 "$BIN"/python3.* "$BIN"/python ;;
  esac
  set -f
  RUN_PATH=$BIN
fi

fake_val() { eval "printf '%s' \"\$FAKE_$1\""; }

# Fill placeholders. $1 text, $2 json|raw
fill() {
  local t=$1 mode=$2 n v
  t=${t//@@CWD@@/$PROJ}
  for n in $FAKE_NAMES; do
    if [ "$mode" = json ] && [ "$n" = PEM ]; then
      v=$FAKE_PEM_JSON
    elif [ "$mode" = json ] && [ "$n" = PEMENC ]; then
      v=$FAKE_PEMENC_JSON
    else
      v=$(fake_val "$n")
    fi
    t=${t//@@$n@@/$v}
  done
  printf '%s' "$t"
}

# Build the hook stdin. $1 event, $2 tool, $3 filled input (JSON, or prompt text)
build_input() {
  if [ "$TOOL" = jq ]; then
    jq -cn --arg ev "$1" --arg tool "$2" --arg cwd "$PROJ" --arg raw "$3" '
      {session_id: "case-table", transcript_path: "/dev/null", cwd: $cwd, permission_mode: "default", hook_event_name: $ev}
      + if $ev == "UserPromptSubmit" then {prompt: $raw}
        else ($raw | fromjson) as $ti
        | {tool_name: $tool, tool_input: (if ($ti | type) == "object" then $ti | del(._response, ._disk) else $ti end), tool_use_id: "toolu_case"}
          + if $ev == "PostToolUse" then
              {tool_response: ((if ($ti | type) == "object" then $ti._response else null end) // (if $tool == "Bash" or $tool == "PowerShell"
                then {stdout: "", stderr: "", interrupted: false, isImage: false}
                else {filePath: ($ti.file_path // $ti.notebook_path // ""), type: "update"} end))}
            else {} end
        end'
  else
    python3 -I -c '
import json, sys
ev, tool, cwd, raw = sys.argv[1:5]
d = {"session_id": "case-table", "transcript_path": "/dev/null", "cwd": cwd, "permission_mode": "default", "hook_event_name": ev}
if ev == "UserPromptSubmit":
    d["prompt"] = raw
else:
    ti = json.loads(raw)
    resp = ti.pop("_response", None) if isinstance(ti, dict) else None
    if isinstance(ti, dict):
        ti.pop("_disk", None)
    d.update({"tool_name": tool, "tool_input": ti, "tool_use_id": "toolu_case"})
    if ev == "PostToolUse":
        if resp is None:
            if tool in ("Bash", "PowerShell"):
                resp = {"stdout": "", "stderr": "", "interrupted": False, "isImage": False}
            else:
                resp = {"filePath": (ti.get("file_path") or ti.get("notebook_path") or "") if isinstance(ti, dict) else "", "type": "update"}
        d["tool_response"] = resp
print(json.dumps(d))' "$1" "$2" "$PROJ" "$3"
  fi
}

# For PostToolUse file tools: write _disk (or Write content) to the target path first.
write_disk() {
  local raw=$1 path content
  if [ "$TOOL" = jq ]; then
    path=$(printf '%s' "$raw" | jq -r 'objects | .file_path // .notebook_path // empty')
    content=$(printf '%s' "$raw" | jq -r 'objects | ._disk // .content // empty')
  else
    path=$(printf '%s' "$raw" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("file_path") or d.get("notebook_path") or "")')
    content=$(printf '%s' "$raw" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("_disk") or d.get("content") or "", end="")')
  fi
  if [ -n "$path" ] && [ -n "$content" ]; then
    mkdir -p "$(dirname "$path")"
    printf '%s\n' "$content" >"$path"
  fi
}

# Classify hook output: deny ask block redact pass exit2 error(rc)
classify() {
  local out=$1 rc=$2 d
  if [ "$rc" -eq 2 ]; then
    echo exit2
    return
  fi
  if [ "$rc" -ne 0 ]; then
    echo "error$rc"
    return
  fi
  if [ -z "$out" ]; then
    echo pass
    return
  fi
  if [ "$TOOL" = jq ]; then
    d=$(printf '%s' "$out" | jq -r 'if .hookSpecificOutput.permissionDecision then .hookSpecificOutput.permissionDecision
      elif .decision == "block" then "block" elif .hookSpecificOutput.updatedToolOutput then "redact"
      elif .hookSpecificOutput.updatedInput then "rewrite" else "pass" end' 2>/dev/null)
  else
    d=$(printf '%s' "$out" | python3 -I -c '
import json, sys
o = json.load(sys.stdin); h = o.get("hookSpecificOutput") or {}
print(h.get("permissionDecision") or ("block" if o.get("decision") == "block" else ("redact" if "updatedToolOutput" in h else ("rewrite" if "updatedInput" in h else "pass"))))' 2>/dev/null)
  fi
  if [ -z "$d" ]; then d=badjson; fi
  echo "$d"
}

hook_for() {
  case $1 in
  PreToolUse) echo "$PLUGIN/hooks/pre-tool-use.sh" ;;
  PostToolUse) echo "$PLUGIN/hooks/post-tool-use.sh" ;;
  UserPromptSubmit) echo "$PLUGIN/hooks/user-prompt-submit.sh" ;;
  esac
}

FAILS=""
TOTAL=0
PASSED=0
ERRF=$WORK/stderr

for table in $TABLES; do
  file=$ROOT/tests/hook_cases/$table.tsv
  if [ ! -f "$file" ]; then
    echo "missing table: $file" >&2
    exit 64
  fi
  while IFS= read -r row || [ -n "$row" ]; do
    # split on single tabs by hand: read with IFS=tab would merge the empty tool column of prompt rows
    id=${row%%$'\t'*}
    row=${row#*$'\t'}
    event=${row%%$'\t'*}
    row=${row#*$'\t'}
    tool=${row%%$'\t'*}
    row=${row#*$'\t'}
    input=${row%%$'\t'*}
    case $id in
    '' | '#'* | id) continue ;;
    esac
    TOTAL=$((TOTAL + 1))
    if [ "$event" = UserPromptSubmit ]; then
      filled=$(fill "$input" raw)
    else
      filled=$(fill "$input" json)
    fi
    if [ "$event" = PostToolUse ]; then
      case $tool in
      Write | Edit | NotebookEdit) write_disk "$filled" ;;
      esac
    fi
    stdin=$(build_input "$event" "$tool" "$filled") || {
      FAILS="$FAILS
  $table/$id: could not build input JSON"
      continue
    }
    out=$(CDPATH='' cd -- "$PROJ" && printf '%s' "$stdin" | env PATH="$RUN_PATH" CLAUDE_PLUGIN_ROOT="$PLUGIN" CLAUDE_PROJECT_DIR="$PROJ" "$HOOK_BASH" "$(hook_for "$event")" 2>"$ERRF")
    rc=$?
    err=$(cat "$ERRF")
    got=$(classify "$out" "$rc")

    if [ "$PARSER" = none ]; then
      want="exit2"
      if [ "$event" = UserPromptSubmit ]; then want=block; fi
    else
      case $table in
      must_pass | known_gaps) want=pass ;;
      must_block)
        case $id in
        ask_*) want=ask ;;
        rw_*) want=rewrite ;;
        *)
          case $event in
          PreToolUse) want=deny ;;
          UserPromptSubmit) want=block ;;
          PostToolUse) want="block|redact" ;;
          esac
          ;;
        esac
        ;;
      esac
    fi

    ok=0
    case "|$want|" in
    *"|$got|"*) ok=1 ;;
    esac
    reason="expected $want, got $got"
    # the hook's first stderr line says why it failed (the hooks never print values; checked below)
    first=${err%%$'\n'*}
    if [ -n "$first" ]; then reason="$reason (stderr: ${first:0:200})"; fi
    if [ "$table" = known_gaps ] && [ "$ok" -eq 0 ] && [ "$PARSER" != none ]; then
      reason="now blocked ($got): move the row to must_block.tsv"
    fi
    # never-print rule: no fake secret value may appear in any hook output
    for n in $FAKE_NAMES ENV_VALUE; do
      v=$(fake_val "$n")
      case "$out$err" in
      *"$v"*)
        ok=0
        reason="hook output contains the fake $n value"
        ;;
      esac
    done
    if [ "$ok" -eq 1 ]; then
      PASSED=$((PASSED + 1))
    else
      FAILS="$FAILS
  $table/$id: $reason"
    fi
  done <"$file"
done

echo "hook cases: $PASSED/$TOTAL passed (parser=$PARSER, bash=$HOOK_BASH)"
if [ -n "$FAILS" ]; then
  echo "failing cases:$FAILS"
  exit 1
fi
exit 0
