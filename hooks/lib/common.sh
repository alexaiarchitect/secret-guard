# shellcheck shell=bash
# shellcheck disable=SC2016,SC2034 # literal $ in jq programs; SG_* globals are read by the hook scripts
# secret-guard: shared code for the hook scripts. Sourced, never run. bash 3.2 compatible.
#
# - reads the hook input from stdin once and parses it with jq, else python3 (isolated mode), else blocks
# - extracts the event, tool name, cwd, prompt and EVERY string leaf of tool_input (not just the first field)
# - emits hook JSON through the parser, so strings are escaped by jq or Python, never by hand
# - loads hooks/patterns/*.txt and the plugin options CLAUDE_PLUGIN_OPTION_*
#
# Never-print rule: nothing here echoes stdin, environment values or matched secret text. Reasons name a file, a
# command word or a pattern name only.

SG_LIB=${BASH_SOURCE[0]}
case $SG_LIB in
*/*) SG_LIB=${SG_LIB%/*} ;;
*) SG_LIB=. ;;
esac
# absolute, because the hooks cd into the session directory before checking paths (Claude Code passes an absolute
# path, so the subshell runs only when a hook is started by a relative path)
case $SG_LIB in
/*) ;;
*)
  SG_LIB=$(CDPATH='' cd -P -- "$SG_LIB" && pwd -P) || {
    printf 'secret-guard: cannot locate the hook library; blocking\n' >&2
    exit 2
  }
  ;;
esac
SG_HOOKS=${SG_LIB%/*}
SG_PATTERNS=$SG_HOOKS/patterns

SG_INSTALL_HINT="secret-guard cannot read Claude Code's hook input: install jq (recommended) or python3, then restart Claude Code. Until then secret-guard blocks every guarded action (fail closed)."

SG_PARSER=""
SG_PY=""
SG_INPUT=""
SG_EVENT=""
SG_TOOL=""
SG_CWD=""
SG_PROMPT=""
SG_RESP_STDOUT=""
SG_RESP_STDERR=""
SG_RESP_TYPE=""
SG_TI_TYPE=""
SG_CMD_TYPE=""
SG_CTRL_KEYS=""
SG_NONSTR_KEYS=""
SG_SID=""
SG_CMD_NAME=""
SG_RESP_TEXT=""
SG_KEYS=()
SG_VALS=()
SG_HIT=""
SG_PATH_FAST=0
SG_RE_BARE_PATH=""
SG_RE_BARE_TEXT=""

# Fail closed: exit 2 blocks PreToolUse and PostToolUse and shows the message. Static text only (a file path at most).
# The message is kept in SG_FAIL_MSG for user-prompt-submit.sh, whose EXIT trap turns any failure into a JSON block
# decision on stdout: a plugin's UserPromptSubmit hook that exits 2 with blank stdout and "No such file" on stderr
# counts as a non-blocking error, so that hook never relies on exit 2.
SG_FAIL_MSG=""
sg_fail() {
  SG_FAIL_MSG=$1
  printf 'secret-guard: %s\n' "$1" >&2
  exit 2
}

sg_pick_parser() {
  if command -v jq >/dev/null 2>&1; then
    SG_PARSER=jq
  elif command -v python3 >/dev/null 2>&1 && python3 -I -c '' >/dev/null 2>&1; then
    SG_PARSER=python
    SG_PY=python3
  else
    sg_fail "$SG_INSTALL_HINT"
  fi
}

# Read stdin once. An empty or whitespace-only input is a failure, not an allow.
# The read builtin takes up to SG_READ_CHUNK bytes without starting a process; a longer input is finished with cat
# (read takes a byte per system call from a pipe, which is slow for large tool output). read also stops at a NUL byte:
# the rest is then appended the same way, so a NUL is dropped exactly as $(cat) drops it.
SG_READ_CHUNK=16384
sg_read_input() {
  local rc=0 rest
  LC_ALL=C IFS='' read -r -d '' -n "$SG_READ_CHUNK" SG_INPUT || rc=$?
  if [ "$rc" -eq 0 ]; then
    rest=$(cat) || sg_fail "could not read the hook input; blocking"
    SG_INPUT=$SG_INPUT$rest
  elif [ "$rc" -ne 1 ]; then
    sg_fail "could not read the hook input; blocking"
  fi
  if ! [[ $SG_INPUT =~ [^[:space:]] ]]; then
    sg_fail "the hook input was empty; blocking"
  fi
}

sg_init() {
  sg_read_input
  sg_pick_parser
}

# The parser prints NUL-terminated records: event, tool, cwd, prompt, tool_response.stdout, tool_response.stderr,
# tool_response type, N, then N (dotted key path, value) pairs for the string leaves of tool_input, then END.
# Framing: records are NUL-terminated, so no record may contain NUL or any byte the hooks use internally as a
# separator (\001-\006, \036, \037). Both parsers therefore remove every C0 control byte except tab, newline and
# carriage return (and DEL) from EVERY key and value before framing; nothing in the input can add, split or end a
# record. A command is checked exactly as if those bytes were not there. Tool output (stdout, stderr) keeps its
# line structure: NUL becomes a newline there (git ls-files -z), for scanning only; redaction works on the
# original JSON in the parser.
# Records: event, tool, cwd, prompt, stdout, stderr, tool_response type, tool_input type, tool_input.command type,
# CTRL (space-separated dotted keys whose value or key held such a control byte: the hook denies a command or path
# that does, because the string it would check is not the string that runs), NONSTR (top-level tool_input keys whose
# value is an array or object), session_id, command_name (PreSkillShellCommand), RTEXT (for Read and MCP tools only:
# the string leaves of tool_response joined by newlines, image and document parts and leaves over 1 MB left out),
# N, then N (dotted key path, value) pairs for the string leaves of tool_input, then END. Exactly one JSON document
# is accepted: two concatenated documents are an error.
SG_JQ_PARSE='
def c: gsub("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]"; "");
def bad: test("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]");
def o: gsub("\u0000"; "\n") | c;
def s: if type == "string" then c else "" end;
def leaves: if type == "string" then c elif type == "array" or type == "object" then ([.. | strings | c] | join("\n")) elif type == "null" then "" else tostring end;
def sleaves: if type == "string" then (if length <= 1048576 then . else empty end)
  elif type == "object" then (if .type == "image" or .type == "document" then empty else (to_entries[] | select(.key != "base64") | .value | sleaves) end)
  elif type == "array" then (.[] | sleaves) else empty end;
def rtext: if (.tool_name | type) == "string" and (.tool_name == "Read" or (.tool_name | startswith("mcp__")))
  then ([.tool_response | sleaves | o] | join("\n")) else "" end;
if type != "object" then error("hook input is not an object") else . end
| (if (.tool_response | type) == "object" then .tool_response else {} end) as $r
| [ .tool_input | if type == "object" then (paths(type == "string") as $p | ($p | map(tostring | c) | join(".")), (getpath($p) | c)) else empty end ] as $kv
| [ (.hook_event_name | s), (.tool_name | s), (.cwd | s), (.prompt | leaves),
    ($r.stdout | if type == "string" then o else "" end), ($r.stderr | if type == "string" then o else "" end),
    (.tool_response | type), (.tool_input | type),
    (if (.tool_input | type) == "object" then (.tool_input.command | type) else "null" end),
    ([ .tool_input | if type == "object" then (paths(type == "string") as $p | select((getpath($p) | bad) or ([$p[] | tostring | bad] | any)) | ($p | map(tostring | c) | join("."))) else empty end ] | join(" ")),
    ([ .tool_input | if type == "object" then (to_entries[] | select((.value | type) == "array" or (.value | type) == "object") | (.key | c)) else empty end ] | join(" ")),
    (.session_id | s), (.command_name | s), rtext,
    (($kv | length) / 2 | floor | tostring) ] + $kv + ["END"]
| map(. + "\u0000") | add'

SG_PY_PARSE='
import json, re, sys
CTRL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
d = json.loads(sys.stdin.buffer.read().decode("utf-8"))
if not isinstance(d, dict):
    sys.exit(3)
def c(v):
    return CTRL.sub("", v)
def s(v):
    return c(v) if isinstance(v, str) else ""
def leaves(v):
    # a prompt that is not a string (an array or object of text parts) is scanned by its string leaves
    if isinstance(v, str):
        return c(v)
    if isinstance(v, (list, dict)):
        out = []
        def walk(x):
            if isinstance(x, str):
                out.append(c(x))
            elif isinstance(x, dict):
                for y in x.values():
                    walk(y)
            elif isinstance(x, list):
                for y in x:
                    walk(y)
        walk(v)
        return "\n".join(out)
    return "" if v is None else c(json.dumps(v))
def o(v):
    return c(v.replace("\x00", "\n")) if isinstance(v, str) else ""
def jtype(v):
    if v is None: return "null"
    if isinstance(v, bool): return "boolean"
    if isinstance(v, (int, float)): return "number"
    if isinstance(v, str): return "string"
    if isinstance(v, list): return "array"
    return "object"
kv = []
ctrl = []
def walk(v, p):
    if isinstance(v, str):
        kv.extend([".".join(c(x) for x in p), c(v)])
        if CTRL.search(v) or any(CTRL.search(x) for x in p):
            ctrl.append(".".join(c(x) for x in p))
    elif isinstance(v, dict):
        for k, x in v.items():
            walk(x, p + [str(k)])
    elif isinstance(v, list):
        for i, x in enumerate(v):
            walk(x, p + [str(i)])
ti = d.get("tool_input")
if isinstance(ti, dict):
    walk(ti, [])
def sleaves(v, out):
    if isinstance(v, str):
        if len(v) <= 1048576:
            out.append(o(v))
    elif isinstance(v, dict):
        if v.get("type") in ("image", "document"):
            return
        for k, x in v.items():
            if k != "base64":
                sleaves(x, out)
    elif isinstance(v, list):
        for x in v:
            sleaves(x, out)
tn = d.get("tool_name")
rt = []
if isinstance(tn, str) and (tn == "Read" or tn.startswith("mcp__")):
    sleaves(d.get("tool_response"), rt)
r = d.get("tool_response")
ro = r if isinstance(r, dict) else {}
out = [s(d.get("hook_event_name")), s(d.get("tool_name")), s(d.get("cwd")), leaves(d.get("prompt")),
       o(ro.get("stdout")), o(ro.get("stderr")), jtype(r), jtype(ti),
       jtype(ti.get("command")) if isinstance(ti, dict) else "null", " ".join(ctrl),
       " ".join(c(str(k)) for k, x in ti.items() if isinstance(x, (list, dict))) if isinstance(ti, dict) else "",
       s(d.get("session_id")), s(d.get("command_name")), "\n".join(rt),
       str(len(kv) // 2)] + kv + ["END"]
w = sys.stdout.buffer
for x in out:
    w.write(x.encode("utf-8", "surrogateescape") + b"\0")
'

sg_parse_stream() {
  if [ "$SG_PARSER" = jq ]; then
    printf '%s' "$SG_INPUT" | jq -n -j '[inputs] | if length != 1 then error("one JSON document expected") else .[0] end | '"$SG_JQ_PARSE" 2>/dev/null
  else
    printf '%s' "$SG_INPUT" | "$SG_PY" -I -c "$SG_PY_PARSE" 2>/dev/null
  fi
}

sg_parse() {
  local rec i=0 n=-1 ok=0
  SG_KEYS=()
  SG_VALS=()
  while IFS= read -r -d '' rec; do
    case $i in
    0) SG_EVENT=$rec ;;
    1) SG_TOOL=$rec ;;
    2) SG_CWD=$rec ;;
    3) SG_PROMPT=$rec ;;
    4) SG_RESP_STDOUT=$rec ;;
    5) SG_RESP_STDERR=$rec ;;
    6) SG_RESP_TYPE=$rec ;;
    7) SG_TI_TYPE=$rec ;;
    8) SG_CMD_TYPE=$rec ;;
    9) SG_CTRL_KEYS=$rec ;;
    10) SG_NONSTR_KEYS=$rec ;;
    11)
      # a session id names the taint store file: letters, digits, _ and - only
      SG_SID=${rec//[!A-Za-z0-9_-]/}
      SG_SID=${SG_SID:0:128}
      ;;
    12) SG_CMD_NAME=$rec ;;
    13) SG_RESP_TEXT=$rec ;;
    14)
      case $rec in
      '' | *[!0-9]*) sg_fail "the hook input could not be parsed; blocking" ;;
      esac
      n=$rec
      ;;
    *)
      local j=$((i - 15))
      if [ "$j" -eq $((n * 2)) ]; then
        if [ "$rec" = END ]; then ok=1; fi
        break
      fi
      if [ $((j % 2)) -eq 0 ]; then
        SG_KEYS[${#SG_KEYS[@]}]=$rec
      else
        SG_VALS[${#SG_VALS[@]}]=$rec
      fi
      ;;
    esac
    i=$((i + 1))
  done < <(sg_parse_stream)
  if [ "$ok" -ne 1 ]; then
    sg_fail "the hook input is not valid JSON or could not be parsed; blocking"
  fi
}

# Run checks from the session's working directory, so relative paths and globs resolve as the tool would.
sg_enter_cwd() {
  if [ -n "$SG_CWD" ] && [ -d "$SG_CWD" ]; then
    CDPATH='' cd -- "$SG_CWD" || sg_fail "could not enter the session directory; blocking"
  fi
}

# ---------------------------------------------------------------- JSON output (escaping done by the parser)

sg_json() {
  # $1 jq program using $a0 and $a1; $2 Python expression using a[0] and a[1]; $3, $4 the strings.
  local jqprog=$1 pyexpr=$2
  if [ "$SG_PARSER" = jq ]; then
    jq -cn --arg a0 "${3-}" --arg a1 "${4-}" "$jqprog"
  else
    "$SG_PY" -I -c "import json, sys; a = sys.argv[1:]; print(json.dumps($pyexpr, separators=(',', ':')))" "${3-}" "${4-}"
  fi
}

# PreToolUse decision: deny or ask, with a reason.
sg_emit_pre() {
  sg_json '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: $a0, permissionDecisionReason: $a1}}' \
    '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": a[0], "permissionDecisionReason": a[1]}}' \
    "$1" "$2"
}

# PostToolUse block: the reason is shown to Claude next to the tool result.
sg_emit_post_block() {
  sg_json '{decision: "block", reason: $a0}' '{"decision": "block", "reason": a[0]}' "$1"
}

# UserPromptSubmit block; suppressOriginalPrompt keeps the prompt text out of the block message.
sg_emit_prompt_block() {
  sg_json '{decision: "block", reason: $a0, hookSpecificOutput: {hookEventName: "UserPromptSubmit", suppressOriginalPrompt: true}}' \
    '{"decision": "block", "reason": a[0], "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}}' \
    "$1"
}

# PreToolUse: keep the call but replace its input with the original plus glob $1, and tell Claude why ($2).
# updatedInput replaces the whole input object, so it is built from the original tool_input by the parser.
sg_emit_updated_glob() {
  if [ "$SG_PARSER" = jq ]; then
    printf '%s' "$SG_INPUT" | jq -c --arg a0 "$1" --arg a1 "$2" \
      '{hookSpecificOutput: {hookEventName: "PreToolUse", updatedInput: (.tool_input + {glob: $a0}), additionalContext: $a1}}'
  else
    printf '%s' "$SG_INPUT" | "$SG_PY" -I -c 'import json, sys
d = json.loads(sys.stdin.buffer.read().decode("utf-8"))
ti = dict(d.get("tool_input") or {})
ti["glob"] = sys.argv[1]
print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": ti, "additionalContext": sys.argv[2]}}, separators=(",", ":")))' "$1" "$2"
  fi
}

# additionalContext for an event.
sg_emit_context() {
  sg_json '{hookSpecificOutput: {hookEventName: $a0, additionalContext: $a1}}' \
    '{"hookSpecificOutput": {"hookEventName": a[0], "additionalContext": a[1]}}' \
    "$1" "$2"
}

# ---------------------------------------------------------------- plugin options

# Split a list option into SG_LIST. How Claude Code serialises a "multiple: true" string option into
# CLAUDE_PLUGIN_OPTION_<KEY> is not documented, so three encodings are accepted: a JSON array
# (["a","b"]), one item per line, or comma-separated items. Surrounding quotes and spaces are trimmed.
sg_split_list() {
  local v=$1 item rest c q
  SG_LIST=()
  v=${v//$'\r'/}
  if ! [[ $v =~ [^[:space:]] ]]; then return 0; fi
  # trim
  v=${v#"${v%%[![:space:]]*}"}
  v=${v%"${v##*[![:space:]]}"}
  if [ "${v:0:1}" = "[" ] && [ "${v:${#v}-1:1}" = "]" ]; then
    rest=${v:1:${#v}-2}
    item=""
    q=0
    while [ -n "$rest" ]; do
      c=${rest:0:1}
      rest=${rest:1}
      if [ "$q" -eq 1 ]; then
        if [ "$c" = "\\" ]; then
          item=$item${rest:0:1}
          rest=${rest:1}
        elif [ "$c" = '"' ]; then
          q=0
        else
          item=$item$c
        fi
      elif [ "$c" = '"' ]; then
        q=1
      elif [ "$c" = , ]; then
        sg_list_add "$item"
        item=""
      else
        item=$item$c
      fi
    done
    sg_list_add "$item"
    return 0
  fi
  local IFS
  if [[ $v == *$'\n'* ]]; then IFS=$'\n'; else IFS=,; fi
  local -a parts
  # shellcheck disable=SC2206 # split on the chosen separator; globbing is off in the hooks
  parts=($v)
  for item in ${parts[@]+"${parts[@]}"}; do
    sg_list_add "$item"
  done
  return 0
}

sg_list_add() {
  local x=$1
  x=${x#"${x%%[![:space:]]*}"}
  x=${x%"${x##*[![:space:]]}"}
  x=${x#\"}
  x=${x%\"}
  x=${x#\'}
  x=${x%\'}
  if [ -n "$x" ]; then SG_LIST[${#SG_LIST[@]}]=$x; fi
  return 0
}

# Glob (as users write paths: *.p12, config/credentials.yml, **/fixtures/*.env) to an ERE fragment.
sg_glob_ere() {
  local g=$1 out="" c i=0 n
  case $g in
  \~/*) if [ -n "${HOME:-}" ]; then g="$HOME/${g#\~/}"; fi ;;
  esac
  g=${g//\\//}
  n=${#g}
  while [ "$i" -lt "$n" ]; do
    c=${g:i:1}
    case $c in
    '*')
      if [ "${g:i+1:1}" = '*' ]; then
        out="$out.*"
        i=$((i + 1))
      else
        out="${out}[^/]*"
      fi
      ;;
    '?') out="${out}[^/]" ;;
    . | + | '(' | ')' | '{' | '}' | '|' | '^' | '$' | '[' | ']' | \\) out="$out\\$c" ;;
    *) out="$out$c" ;;
    esac
    i=$((i + 1))
  done
  SG_ERE=$out
}

# ---------------------------------------------------------------- patterns

SG_B='(^|[^A-Za-z0-9_.-])'
SG_E='($|[^A-Za-z0-9_])'

# Escape regex metacharacters in a literal string. Sets SG_ESC.
sg_re_escape() {
  local t=$1 c out="" i=0 n=${#1}
  # fast paths: a typical path has no metacharacter but dots
  case $t in
  *[!A-Za-z0-9/_.-]*) ;;
  *)
    SG_ESC=${t//./\\.}
    return 0
    ;;
  esac
  while [ "$i" -lt "$n" ]; do
    c=${t:i:1}
    case $c in
    . | + | '(' | ')' | '{' | '}' | '|' | '^' | '$' | '[' | ']' | '*' | '?' | \\) out="$out\\$c" ;;
    *) out="$out$c" ;;
    esac
    i=$((i + 1))
  done
  SG_ESC=$out
}

# %ROOT%: the start of a path at the top of the project or the home folder (secrets/x, ./secrets/x,
# /project/secrets/x, ~/secrets/x), so a source folder that happens to be called secrets (src/secrets/) is not.
sg_root_macro() {
  local r='(^|[^A-Za-z0-9_./-])(\./)?' d seen=$'\n'
  for d in "${SG_CWD:-}" "${PWD:-}" "${HOME:-}" '~'; do
    d=${d%/}
    if [ -n "$d" ]; then
      # the session directory is usually also $PWD: one alternative each
      case $seen in *$'\n'"$d"$'\n'*) continue ;; esac
      seen=$seen$d$'\n'
      sg_re_escape "$d"
      r="$r|^$SG_ESC/"
    fi
  done
  SG_ROOT="($r)"
}

# Read a pattern file into SG_LINES (comments and blank lines dropped, CR removed).
sg_read_lines() {
  local line
  SG_LINES=()
  if [ ! -e "$1" ]; then sg_fail "pattern file $1 is missing; blocking"; fi
  if [ ! -f "$1" ] || [ ! -r "$1" ]; then sg_fail "pattern file $1 is not a readable file; blocking"; fi
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    case $line in
    '' | '#'*) continue ;;
    esac
    SG_LINES[${#SG_LINES[@]}]=$line
  done <"$1"
  return 0
}

sg_alt() {
  # append $2 to the alternation held in the variable named $1
  local cur=${!1}
  if [ -n "$cur" ]; then cur="$cur|($2)"; else cur="($2)"; fi
  printf -v "$1" '%s' "$cur"
}

# Static patterns are precompiled by dev/compile_patterns.py into hooks/patterns/compiled.sh (the same loaders below,
# run once at build time, with %ROOT% left in place). The hooks trust that file (tests/test_patterns.py checks it is
# up to date with the .txt sources); only %ROOT% and the plugin options are filled in at run time. Without the file,
# the loaders read the .txt sources directly (same result, slower).
SG_COMPILED=0
sg_load_compiled() {
  if [ "$SG_COMPILED" -eq 0 ] && [ -z "${SG_NO_COMPILED:-}" ] && [ -f "$SG_PATTERNS/compiled.sh" ]; then
    # shellcheck source-path=SCRIPTDIR source=../patterns/compiled.sh
    . "$SG_PATTERNS/compiled.sh" || sg_fail "pattern file $SG_PATTERNS/compiled.sh could not be loaded; blocking"
    SG_COMPILED=1
  fi
  [ "$SG_COMPILED" -eq 1 ]
}

# paths.txt -> SGC_BLOCK_PATH, SGC_BLOCK_TEXT, SGC_ALLOW, SGC_FORCE, with %ROOT% replaced by $SG_ROOT.
sg_build_paths() {
  local line re
  SGC_BLOCK_PATH=""
  SGC_BLOCK_TEXT=""
  SGC_ALLOW=""
  SGC_FORCE=""
  SGC_BARE_PATH=""
  SGC_BARE_TEXT=""
  sg_read_lines "$SG_PATTERNS/paths.txt"
  for line in ${SG_LINES[@]+"${SG_LINES[@]}"}; do
    re=${line//%B%/$SG_B}
    re=${re//%E%/$SG_E}
    re=${re//%ROOT%/"$SG_ROOT"}
    case $re in
    '!'*) sg_alt SGC_ALLOW "${re#!}" ;;
    force:*) sg_alt SGC_FORCE "${re#force:}" ;;
    path:*) sg_alt SGC_BLOCK_PATH "${re#path:}" ;;
    *)
      sg_alt SGC_BLOCK_PATH "$re"
      sg_alt SGC_BLOCK_TEXT "$re"
      ;;
    esac
    # lines that need no dot and no slash: the only ones a bare word can match (see sg_path_hit)
    case $line in
    '!'* | force:* | *'\.'* | */*) ;;
    path:*) sg_alt SGC_BARE_PATH "${re#path:}" ;;
    *)
      sg_alt SGC_BARE_PATH "$re"
      sg_alt SGC_BARE_TEXT "$re"
      ;;
    esac
  done
  return 0
}

# Join the array named $1 with $SG_ROOT between its parts. Sets SG_JOINED.
sg_root_join() {
  local -a parts
  local i=1
  eval 'parts=("${'"$1"'[@]}")'
  SG_JOINED=${parts[0]-}
  while [ "$i" -lt "${#parts[@]}" ]; do
    SG_JOINED=$SG_JOINED$SG_ROOT${parts[i]}
    i=$((i + 1))
  done
}

# Build SG_RE_BLOCK_PATH (for path values), SG_RE_BLOCK_TEXT (for code and free text) and SG_RE_ALLOW.
sg_load_paths() {
  local item
  sg_root_macro
  if sg_load_compiled; then
    # compiled.sh holds each alternation as the parts around %ROOT% (a ${//} on these long strings is slow in 3.2)
    sg_root_join SGC_BLOCK_PATH_PARTS
    SG_RE_BLOCK_PATH=$SG_JOINED
    sg_root_join SGC_BLOCK_TEXT_PARTS
    SG_RE_BLOCK_TEXT=$SG_JOINED
    sg_root_join SGC_ALLOW_PARTS
    SG_RE_ALLOW=$SG_JOINED
    sg_root_join SGC_FORCE_PARTS
    SG_RE_FORCE=$SG_JOINED
  else
    sg_build_paths
    SG_RE_BLOCK_PATH=$SGC_BLOCK_PATH
    SG_RE_BLOCK_TEXT=$SGC_BLOCK_TEXT
    SG_RE_ALLOW=$SGC_ALLOW
    SG_RE_FORCE=$SGC_FORCE
  fi
  SG_RE_BARE_PATH=$SGC_BARE_PATH
  SG_RE_BARE_TEXT=$SGC_BARE_TEXT
  # plugin options can name anything (a glob without a dot): the fast path is used only without them
  SG_PATH_FAST=1
  if [[ ${CLAUDE_PLUGIN_OPTION_EXTRA_BLOCKED_PATHS:-}${CLAUDE_PLUGIN_OPTION_ALLOWED_PATHS:-} =~ [^[:space:]] ]]; then
    SG_PATH_FAST=0
  fi
  SG_EXTRA_GLOBS=()
  sg_split_list "${CLAUDE_PLUGIN_OPTION_EXTRA_BLOCKED_PATHS:-}"
  SG_EXTRA_GLOBS=(${SG_LIST[@]+"${SG_LIST[@]}"})
  for item in ${SG_LIST[@]+"${SG_LIST[@]}"}; do
    sg_glob_ere "$item"
    sg_alt SG_RE_BLOCK_PATH "(^|[^A-Za-z0-9_.-])$SG_ERE$SG_E"
    sg_alt SG_RE_BLOCK_TEXT "(^|[^A-Za-z0-9_.-])$SG_ERE$SG_E"
  done
  sg_split_list "${CLAUDE_PLUGIN_OPTION_ALLOWED_PATHS:-}"
  for item in ${SG_LIST[@]+"${SG_LIST[@]}"}; do
    sg_glob_ere "$item"
    sg_alt SG_RE_ALLOW "(^|[^A-Za-z0-9_.-])$SG_ERE($|[^A-Za-z0-9_.-])"
  done
  return 0
}

# env-dump.txt -> RE_DUMP, RE_PRINTER, RE_CODE, RE_JQCODE, RE_SECRETNAME, RE_SCRIPT_DUMP (see that file for the kinds);
# code-obfuscation.txt -> RE_CODE_OBF (direct), RE_CODE_PRIM and RE_CODE_SINK.
# A dump or printer regex that starts with ^ and literal text (^gh auth token, ^security , ^python[0-9.]* -m) can only
# match a command that starts with that text: the text goes into RE_*_PFX (one per line). The others (unanchored,
# or starting with a group) form RE_*_REST, which is always tried (see sg_cmd_match). A literal character followed by
# a quantifier is optional, so it is left out; a top-level | means no prefix at all.
sg_cmd_prefix() {
  local lit next c i=0 depth=0 br=0
  SG_PFX=""
  # a | outside every group and bracket expression: alternatives without the prefix
  while [ "$i" -lt "${#1}" ]; do
    c=${1:i:1}
    i=$((i + 1))
    if [ "$br" -eq 1 ]; then
      if [ "$c" = ']' ]; then br=0; fi
      continue
    fi
    case $c in
    \\) i=$((i + 1)) ;;
    '[') br=1 ;;
    '(') depth=$((depth + 1)) ;;
    ')') depth=$((depth - 1)) ;;
    '|') if [ "$depth" -eq 0 ]; then return 0; fi ;;
    esac
  done
  if [[ $1 =~ ^\^([A-Za-z0-9_\ :-]+)(.?) ]]; then
    lit=${BASH_REMATCH[1]}
    next=${BASH_REMATCH[2]}
    case $next in
    '?' | '*' | '+' | '{') lit=${lit%?} ;;
    esac
    SG_PFX=$lit
  fi
  return 0
}

sg_build_cmd_patterns() {
  local line kind re
  RE_DUMP=""
  RE_PRINTER=""
  RE_CODE=""
  RE_JQCODE=""
  RE_SECRETNAME=""
  RE_SCRIPT_DUMP=""
  RE_DUMP_PFX=""
  RE_DUMP_REST=""
  RE_PRINTER_PFX=""
  RE_PRINTER_REST=""
  sg_read_lines "$SG_PATTERNS/env-dump.txt"
  for line in ${SG_LINES[@]+"${SG_LINES[@]}"}; do
    kind=${line%%$'\t'*}
    re=${line#*$'\t'}
    case $kind in
    dump | printer)
      if [ "$kind" = dump ]; then sg_alt RE_DUMP "$re"; else sg_alt RE_PRINTER "$re"; fi
      sg_cmd_prefix "$re"
      if [ -z "$SG_PFX" ] && [ "$kind" = dump ]; then sg_alt RE_DUMP_REST "$re"; fi
      if [ -z "$SG_PFX" ] && [ "$kind" = printer ]; then sg_alt RE_PRINTER_REST "$re"; fi
      if [ -n "$SG_PFX" ] && [ "$kind" = dump ]; then
        case $'\n'"$RE_DUMP_PFX"$'\n' in *$'\n'"$SG_PFX"$'\n'*) ;; *) RE_DUMP_PFX="${RE_DUMP_PFX:+$RE_DUMP_PFX$'\n'}$SG_PFX" ;; esac
      fi
      if [ -n "$SG_PFX" ] && [ "$kind" = printer ]; then
        case $'\n'"$RE_PRINTER_PFX"$'\n' in *$'\n'"$SG_PFX"$'\n'*) ;; *) RE_PRINTER_PFX="${RE_PRINTER_PFX:+$RE_PRINTER_PFX$'\n'}$SG_PFX" ;; esac
      fi
      ;;
    code) sg_alt RE_CODE "$re" ;;
    jqcode) sg_alt RE_JQCODE "$re" ;;
    secretname) sg_alt RE_SECRETNAME "$re" ;;
    scriptdump) sg_alt RE_SCRIPT_DUMP "$re" ;;
    esac
  done
  # code-obfuscation.txt: kind<TAB>regex (direct, prim, sink)
  RE_CODE_OBF=""
  RE_CODE_PRIM=""
  RE_CODE_SINK=""
  sg_read_lines "$SG_PATTERNS/code-obfuscation.txt"
  for line in ${SG_LINES[@]+"${SG_LINES[@]}"}; do
    kind=${line%%$'\t'*}
    re=${line#*$'\t'}
    case $kind in
    direct) sg_alt RE_CODE_OBF "$re" ;;
    prim) sg_alt RE_CODE_PRIM "$re" ;;
    sink) sg_alt RE_CODE_SINK "$re" ;;
    esac
  done
  # a sink call whose argument (one level of nested parentheses) holds a prim; a sink called on a plain name (the
  # name is group 4: sink is (prefix)(names) inside the alternation group)
  RE_CODE_SINKPRIM=""
  RE_CODE_SINKVAR=""
  if [ -n "$RE_CODE_PRIM" ] && [ -n "$RE_CODE_SINK" ]; then
    RE_CODE_SINKPRIM="($RE_CODE_SINK)[[:space:]]*\\(([^()]|\\([^()]*\\))*($RE_CODE_PRIM)"
    RE_CODE_SINKVAR="($RE_CODE_SINK)[[:space:]]*\\([[:space:]]*([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*[,)]"
  fi
  return 0
}

# Does the normalised command $2 ("name arg arg") match the dump (or printer) patterns ($1 = DUMP or PRINTER)?
# Case-insensitive. The full alternation is tried only when the command starts with one of its literal prefixes.
sg_cmd_match() {
  local pfx rest full p
  if [ "$1" = DUMP ]; then
    pfx=$RE_DUMP_PFX rest=$RE_DUMP_REST full=$RE_DUMP
  else
    pfx=$RE_PRINTER_PFX rest=$RE_PRINTER_REST full=$RE_PRINTER
  fi
  local IFS=$'\n'
  shopt -s nocasematch
  for p in $pfx; do
    case $2 in
    "$p"*)
      unset IFS
      sg_match "$full" "$2" i
      return $?
      ;;
    esac
  done
  unset IFS
  shopt -u nocasematch
  sg_match "$rest" "$2" i
}

sg_load_cmd_patterns() {
  if ! sg_load_compiled; then sg_build_cmd_patterns; fi
  return 0
}

# sweep-names.txt -> SG_LINES_SWEEP (the globs) and FIND_EXPR (the find expression that lists candidates;
# case-insensitive: macOS and Windows file systems are).
sg_build_sweep_names() {
  local g
  FIND_EXPR=()
  sg_read_lines "$SG_PATTERNS/sweep-names.txt"
  SG_LINES_SWEEP=(${SG_LINES[@]+"${SG_LINES[@]}"})
  for g in ${SG_LINES[@]+"${SG_LINES[@]}"}; do
    if [ "${#FIND_EXPR[@]}" -gt 0 ]; then FIND_EXPR[${#FIND_EXPR[@]}]=-o; fi
    case $g in
    */)
      FIND_EXPR[${#FIND_EXPR[@]}]=-ipath
      FIND_EXPR[${#FIND_EXPR[@]}]="*/${g%/}/*"
      ;;
    */*)
      FIND_EXPR[${#FIND_EXPR[@]}]=-ipath
      FIND_EXPR[${#FIND_EXPR[@]}]="*/$g"
      ;;
    *)
      FIND_EXPR[${#FIND_EXPR[@]}]=-iname
      FIND_EXPR[${#FIND_EXPR[@]}]=$g
      ;;
    esac
  done
  return 0
}

sg_load_sweep_names() {
  if ! sg_load_compiled; then sg_build_sweep_names; fi
  return 0
}

# Does TEXT name a blocked path? $2 = path (default) or text. Sets SG_HIT to the matched name.
# Case-insensitive, because macOS and Windows file systems are. Allowed names are set aside first.
sg_path_hit() {
  local t=$1 mode=${2:-path} guard=0 re m
  SG_HIT=""
  if [ -z "$t" ]; then return 1; fi
  if [ "${#t}" -gt "$SG_BIG" ]; then
    sg_path_hit_big "$t" "$mode"
    return $?
  fi
  # fast path: a word without a dot, a slash or a backslash can only match the few patterns that need neither
  # (SG_RE_BARE_*: lines of paths.txt with no "\." and no "/"; tests/test_patterns.py proves every other line needs
  # one). Matching the full alternation costs about a millisecond in bash, most of a simple command's budget.
  if [ "$SG_PATH_FAST" -eq 1 ]; then
    case $t in
    *[./\\]*) ;;
    *)
      if [ "$mode" = text ]; then re=$SG_RE_BARE_TEXT; else re=$SG_RE_BARE_PATH; fi
      shopt -s nocasematch
      if [ -n "$re" ] && [[ $t =~ $re ]]; then
        shopt -u nocasematch
        m=${BASH_REMATCH[0]}
        m=${m#[!A-Za-z0-9_./~-]}
        m=${m%[!A-Za-z0-9_./~-]}
        SG_HIT=${m:0:80}
        if [ -z "$SG_HIT" ]; then SG_HIT="a secret file"; fi
        return 0
      fi
      shopt -u nocasematch
      return 1
      ;;
    esac
  fi
  t=${t//\\//}
  shopt -s nocasematch
  if [ -n "$SG_RE_FORCE" ] && [[ $t =~ $SG_RE_FORCE ]]; then
    shopt -u nocasematch
    m=${BASH_REMATCH[0]}
    m=${m#/}
    SG_HIT=${m:0:80}
    return 0
  fi
  if [ -n "$SG_RE_ALLOW" ]; then
    while [[ $t =~ $SG_RE_ALLOW ]] && [ "$guard" -lt 64 ]; do
      m=${BASH_REMATCH[0]}
      if [ -z "$m" ]; then break; fi
      t=${t/"$m"/ }
      guard=$((guard + 1))
    done
  fi
  if [ "$mode" = text ]; then re=$SG_RE_BLOCK_TEXT; else re=$SG_RE_BLOCK_PATH; fi
  if [ -n "$re" ] && [[ $t =~ $re ]]; then
    shopt -u nocasematch
    m=${BASH_REMATCH[0]}
    m=${m#[!A-Za-z0-9_./~-]}
    m=${m%[!A-Za-z0-9_./~-]}
    m=${m//$'\036'/ }
    m=${m#/}
    m=${m#/}
    SG_HIT=${m:0:80}
    if [ -z "$SG_HIT" ]; then SG_HIT="a secret file"; fi
    return 0
  fi
  shopt -u nocasematch
  return 1
}

# Above SG_BIG characters, bash [[ =~ ]] gets slow (roughly cubic on long text with these alternations), so large
# text is matched in one awk pass instead: linear time, same patterns (POSIX ERE), lower-cased for
# case-insensitivity. Same result as the bash path.
SG_BIG=2048
SG_AWK_PATH='BEGIN { RS = "\001" }
{
  t = tolower($0)
  gsub(/\\/, "/", t)
  a = tolower(ENVIRON["SG_AWK_ALLOW"])
  b = tolower(ENVIRON["SG_AWK_BLOCK"])
  f = tolower(ENVIRON["SG_AWK_FORCE"])
  if (f != "" && match(t, f)) { print substr(t, RSTART, RLENGTH); found = 1; exit }
  if (a != "") gsub(a, " ", t)
  if (b != "" && match(t, b)) { print substr(t, RSTART, RLENGTH); found = 1; exit }
}
END { exit(found ? 0 : 1) }'

sg_path_hit_big() {
  local t=$1 mode=$2 re m
  if [ "$mode" = text ]; then re=$SG_RE_BLOCK_TEXT; else re=$SG_RE_BLOCK_PATH; fi
  if [ -z "$re" ]; then return 1; fi
  m=$(printf '%s' "$t" | SG_AWK_ALLOW=$SG_RE_ALLOW SG_AWK_BLOCK=$re SG_AWK_FORCE=$SG_RE_FORCE awk "$SG_AWK_PATH") || return 1
  m=${m//$'\n'/ }
  m=${m#[!A-Za-z0-9_./~-]}
  m=${m%[!A-Za-z0-9_./~-]}
  m=${m#/}
  SG_HIT=${m:0:80}
  if [ -z "$SG_HIT" ]; then SG_HIT="a secret file"; fi
  return 0
}

# Match RE against TEXT in linear time: bash for short text, grep -E for long text. $3 = i for case-insensitive.
sg_match() {
  local re=$1 t=$2 ci=${3-}
  if [ -z "$re" ]; then return 1; fi
  if [ "${#t}" -le "$SG_BIG" ]; then
    if [ "$ci" = i ]; then shopt -s nocasematch; fi
    if [[ $t =~ $re ]]; then
      shopt -u nocasematch
      return 0
    fi
    shopt -u nocasematch
    return 1
  fi
  if [ "$ci" = i ]; then
    printf '%s' "$t" | grep -qiE -- "$re"
  else
    printf '%s' "$t" | grep -qE -- "$re"
  fi
}

# Credential shapes: SG_SHAPE_NAMES / SG_SHAPE_RES (detection, POSIX ERE), SG_SHAPE_RED (redaction regex for jq and
# Python: the optional third column, else the detection regex), SG_SHAPE_KEEP (the optional fourth column: a regex
# for text before the value that stays), SG_SHAPE_SCOPE (all; redact for a name written redact:NAME: such a shape is
# redacted from tool output but does not block a prompt or a written file; shell for a redact: shape with a keep
# column: redacted from Bash, PowerShell and Grep output only) and SG_SHAPES_RE (the shapes of scope all, for grep -E).
sg_build_shapes() {
  local line name re red keep scope
  SG_SHAPE_NAMES=()
  SG_SHAPE_RES=()
  SG_SHAPE_RED=()
  SG_SHAPE_KEEP=()
  SG_SHAPE_SCOPE=()
  SG_SHAPES_RE=""
  sg_read_lines "$SG_PATTERNS/credential-shapes.txt"
  for line in ${SG_LINES[@]+"${SG_LINES[@]}"}; do
    name=${line%%$'\t'*}
    re=${line#*$'\t'}
    if [ "$name" = "$line" ] || [ -z "$re" ]; then continue; fi
    red=$re
    keep=""
    case $re in
    *$'\t'*)
      red=${re#*$'\t'}
      re=${re%%$'\t'*}
      case $red in
      *$'\t'*)
        keep=${red#*$'\t'}
        red=${red%%$'\t'*}
        ;;
      esac
      ;;
    esac
    scope=all
    case $name in
    redact:*)
      scope=redact
      name=${name#redact:}
      if [ -n "$keep" ]; then scope=shell; fi
      ;;
    esac
    SG_SHAPE_NAMES[${#SG_SHAPE_NAMES[@]}]=$name
    SG_SHAPE_RES[${#SG_SHAPE_RES[@]}]=$re
    SG_SHAPE_RED[${#SG_SHAPE_RED[@]}]=$red
    SG_SHAPE_KEEP[${#SG_SHAPE_KEEP[@]}]=$keep
    SG_SHAPE_SCOPE[${#SG_SHAPE_SCOPE[@]}]=$scope
    if [ "$scope" = all ]; then
      if [ -n "$SG_SHAPES_RE" ]; then SG_SHAPES_RE="$SG_SHAPES_RE|$re"; else SG_SHAPES_RE=$re; fi
    fi
  done
  return 0
}

sg_load_shapes() {
  if ! sg_load_compiled; then sg_build_shapes; fi
  return 0
}

# Which credential shapes occur in TEXT? Sets SG_SHAPE_HITS (comma-separated names, each once). $2 = detect (default:
# prompts, written files: shapes of scope all), output (Read and MCP output: also the redact-only shapes) or shell
# (Bash, PowerShell, Grep output: every shape, the assignment shape included).
# Case-sensitive. The matched values stay in this process and are never printed.
sg_scan_shapes() {
  local t=$1 mode=${2:-detect} i=0 n=${#SG_SHAPE_RES[@]} names
  SG_SHAPE_HITS=""
  shopt -u nocasematch
  if [ "${#t}" -gt "$SG_BIG" ]; then
    names=$(printf '%s' "$t" | SG_AWK_SHAPES="$(sg_shape_table "$mode-detect")" awk 'BEGIN { RS = "\001" }
      { n = split(ENVIRON["SG_AWK_SHAPES"], L, "\n")
        for (k = 1; k <= n; k++) { if (L[k] == "") continue; split(L[k], P, "\t"); if (match($0, P[2])) out = out (out == "" ? "" : ", ") P[1] }
        print out }')
    SG_SHAPE_HITS=$names
  else
    while [ "$i" -lt "$n" ]; do
      if sg_shape_in "$mode" "${SG_SHAPE_SCOPE[i]}" && [[ $t =~ ${SG_SHAPE_RES[i]} ]]; then
        if [ -n "$SG_SHAPE_HITS" ]; then SG_SHAPE_HITS="$SG_SHAPE_HITS, ${SG_SHAPE_NAMES[i]}"; else SG_SHAPE_HITS=${SG_SHAPE_NAMES[i]}; fi
      fi
      i=$((i + 1))
    done
  fi
  if [ -n "$SG_SHAPE_HITS" ]; then return 0; fi
  return 1
}

# Is a shape of scope $2 used in mode $1 (detect, output or shell)?
sg_shape_in() {
  case $1/$2 in
  */all | output/redact | shell/redact | shell/shell) return 0 ;;
  esac
  return 1
}

# Lines for the parsers and awk: $1 = MODE (detect, output or shell: name<TAB>keep<TAB>value, the jq/Python redaction
# regexes, keep empty for most shapes) or MODE-detect (name<TAB>POSIX ERE detection regex).
sg_shape_table() {
  local i=0 n=${#SG_SHAPE_RES[@]} out="" mode=${1%-detect}
  while [ "$i" -lt "$n" ]; do
    if sg_shape_in "$mode" "${SG_SHAPE_SCOPE[i]}"; then
      if [ "$1" = "$mode" ]; then
        out="$out${SG_SHAPE_NAMES[i]}"$'\t'"${SG_SHAPE_KEEP[i]-}"$'\t'"${SG_SHAPE_RED[i]}"$'\n'
      else
        out="$out${SG_SHAPE_NAMES[i]}"$'\t'"${SG_SHAPE_RES[i]}"$'\n'
      fi
    fi
    i=$((i + 1))
  done
  printf '%s' "$out"
}

# ---------------------------------------------------------------- hard links

# Hard links: a second name for the same file (ln .env notes.txt). Path rules match names, so an existing regular
# file that passed them is compared, with the builtin test -ef (same device and inode), against the secret files in
# a few folders: the session folder, the project folder, the operand's own folder, and one level below each (secret
# folders such as secrets/ or .ssh/ count whole). Candidates come from one directory read per folder, names matched
# against hooks/patterns/sweep-names.txt and then confirmed by the path patterns; at most 64 folders per call, and
# dependency and build folders are skipped. A hard link elsewhere is a documented limit.
HL_PAT=""
HL_DIRPAT=""
HL_SEEN=$'\n'
HL_CANDS=()
HL_DIRS=0
hl_build() {
  local g files="" dirs=""
  for g in ${SG_LINES_SWEEP[@]+"${SG_LINES_SWEEP[@]}"}; do
    case $g in
    */) dirs="$dirs|${g%/}" ;;
    */*) ;;
    *) files="$files|$g" ;;
    esac
  done
  HL_PAT="@(${files#|})"
  HL_DIRPAT="@(${dirs#|})"
}
# Add the secret files of folder $1 to HL_CANDS; $2 = 1 to go one level down, $3 = 1 when the folder is a secret one.
hl_scan() {
  local d=${1%/} down=$2 all=${3-0} e name k=0
  local -a ents
  if [ -z "$d" ]; then d=/; fi
  case $HL_SEEN in *$'\n'"$d"$'\n'*) return 0 ;; esac
  HL_SEEN=$HL_SEEN$d$'\n'
  if [ "$HL_DIRS" -ge 64 ] || [ ! -d "$d" ] || [ ! -r "$d" ]; then return 0; fi
  HL_DIRS=$((HL_DIRS + 1))
  set +f
  shopt -s nullglob dotglob
  ents=("$d"/*)
  shopt -u nullglob dotglob
  set -f
  shopt -s extglob nocasematch
  for e in ${ents[@]+"${ents[@]}"}; do
    k=$((k + 1))
    if [ "$k" -gt 500 ]; then break; fi
    name=${e##*/}
    if [ -L "$e" ]; then continue; fi
    if [ -d "$e" ]; then
      if [ "$down" -eq 1 ]; then
        case $name in
        node_modules | .git | vendor | venv | .venv | dist | build | target | __pycache__ | .cache | .next | coverage | .tox | .gradle | Pods) ;;
        *)
          # shellcheck disable=SC2053 # HL_DIRPAT is a pattern
          if [[ $name == $HL_DIRPAT ]]; then hl_scan "$e" 0 1; else hl_scan "$e" 0 0; fi
          shopt -s extglob nocasematch
          ;;
        esac
      fi
      continue
    fi
    # shellcheck disable=SC2053 # HL_PAT is a pattern
    if [ -f "$e" ] && { [ "$all" -eq 1 ] || [[ $name == $HL_PAT ]]; }; then
      HL_CANDS[${#HL_CANDS[@]}]=$e
    fi
  done
  shopt -u extglob nocasematch
  return 0
}
# Is the existing regular file $1 (relative to CMD_BASE, else $PWD) a hard link to a secret file? Sets SG_HIT.
hardlink_hit() {
  local f=$1 fa d c here=${CMD_BASE:-$PWD}
  f=${f#$'\005'}
  case $f in
  /*) fa=$f ;;
  *) fa=$here/$f ;;
  esac
  if [ ! -f "$fa" ] || [ -L "$fa" ]; then return 1; fi
  if [ -z "$HL_PAT" ]; then hl_build; fi
  d=${fa%/*}
  if [ -z "$d" ]; then d=/; fi
  hl_scan "$PWD" 1
  if [ -n "${CLAUDE_PROJECT_DIR:-}" ]; then hl_scan "$CLAUDE_PROJECT_DIR" 1; fi
  if [ "$here" != "$PWD" ]; then hl_scan "$here" 1; fi
  hl_scan "$d" 1
  for c in ${HL_CANDS[@]+"${HL_CANDS[@]}"}; do
    if [ "$fa" -ef "$c" ]; then
      # the same file under its own name is not a hard link; the path checks decide about it
      if [ "${fa##*/}" = "${c##*/}" ] && [ "${fa%/*}" -ef "${c%/*}" ]; then continue; fi
      if sg_path_hit "$c" path || sg_path_hit "${c#"$PWD"/}" path; then
        SG_HIT="$f (a hard link to ${c#"$PWD"/})"
        return 0
      fi
    fi
  done
  return 1
}
