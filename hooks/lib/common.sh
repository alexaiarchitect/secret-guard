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
# absolute, because the hooks cd into the session directory before checking paths
SG_LIB=$(cd "$SG_LIB" && pwd -P) || {
  printf 'secret-guard: cannot locate the hook library; blocking\n' >&2
  exit 2
}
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
SG_KEYS=()
SG_VALS=()
SG_HIT=""

# Fail closed: exit 2 blocks PreToolUse and UserPromptSubmit and shows the message. Static text only.
sg_fail() {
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
sg_read_input() {
  SG_INPUT=$(cat) || sg_fail "could not read the hook input; blocking"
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
# value is an array or object), N, then N (dotted key path, value) pairs for the string leaves of tool_input, then
# END. Exactly one JSON document is accepted: two concatenated documents are an error.
SG_JQ_PARSE='
def c: gsub("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]"; "");
def bad: test("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]");
def o: gsub("\u0000"; "\n") | c;
def s: if type == "string" then c else "" end;
if type != "object" then error("hook input is not an object") else . end
| (if (.tool_response | type) == "object" then .tool_response else {} end) as $r
| [ .tool_input | if type == "object" then (paths(type == "string") as $p | ($p | map(tostring | c) | join(".")), (getpath($p) | c)) else empty end ] as $kv
| [ (.hook_event_name | s), (.tool_name | s), (.cwd | s), (.prompt | s),
    ($r.stdout | if type == "string" then o else "" end), ($r.stderr | if type == "string" then o else "" end),
    (.tool_response | type), (.tool_input | type),
    (if (.tool_input | type) == "object" then (.tool_input.command | type) else "null" end),
    ([ .tool_input | if type == "object" then (paths(type == "string") as $p | select((getpath($p) | bad) or ([$p[] | tostring | bad] | any)) | ($p | map(tostring | c) | join("."))) else empty end ] | join(" ")),
    ([ .tool_input | if type == "object" then (to_entries[] | select((.value | type) == "array" or (.value | type) == "object") | (.key | c)) else empty end ] | join(" ")),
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
r = d.get("tool_response")
ro = r if isinstance(r, dict) else {}
out = [s(d.get("hook_event_name")), s(d.get("tool_name")), s(d.get("cwd")), s(d.get("prompt")),
       o(ro.get("stdout")), o(ro.get("stderr")), jtype(r), jtype(ti),
       jtype(ti.get("command")) if isinstance(ti, dict) else "null", " ".join(ctrl),
       " ".join(c(str(k)) for k, x in ti.items() if isinstance(x, (list, dict))) if isinstance(ti, dict) else "",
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
      case $rec in
      '' | *[!0-9]*) sg_fail "the hook input could not be parsed; blocking" ;;
      esac
      n=$rec
      ;;
    *)
      local j=$((i - 12))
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
    cd "$SG_CWD" || sg_fail "could not enter the session directory; blocking"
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
  local r='(^|[^A-Za-z0-9_./-])(\./)?' d
  for d in "${SG_CWD:-}" "${PWD:-}" "${HOME:-}" '~'; do
    if [ -n "$d" ] && [ "$d" != / ]; then
      sg_re_escape "${d%/}"
      r="$r|^$SG_ESC/"
    fi
  done
  SG_ROOT="($r)"
}

# Read a pattern file into SG_LINES (comments and blank lines dropped, CR removed).
sg_read_lines() {
  local line
  SG_LINES=()
  if [ ! -r "$1" ]; then sg_fail "pattern file ${1##*/} is missing; blocking"; fi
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

# Build SG_RE_BLOCK_PATH (for path values), SG_RE_BLOCK_TEXT (for code and free text) and SG_RE_ALLOW.
sg_load_paths() {
  local line re item
  SG_RE_BLOCK_PATH=""
  SG_RE_BLOCK_TEXT=""
  SG_RE_ALLOW=""
  SG_RE_FORCE=""
  sg_read_lines "$SG_PATTERNS/paths.txt"
  sg_root_macro
  for line in ${SG_LINES[@]+"${SG_LINES[@]}"}; do
    re=${line//%B%/$SG_B}
    re=${re//%E%/$SG_E}
    re=${re//%ROOT%/$SG_ROOT}
    case $re in
    '!'*) sg_alt SG_RE_ALLOW "${re#!}" ;;
    force:*) sg_alt SG_RE_FORCE "${re#force:}" ;;
    path:*) sg_alt SG_RE_BLOCK_PATH "${re#path:}" ;;
    *)
      sg_alt SG_RE_BLOCK_PATH "$re"
      sg_alt SG_RE_BLOCK_TEXT "$re"
      ;;
    esac
  done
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
# Python: the optional third column, else the detection regex), and SG_SHAPES_RE (all of them, for grep -E).
sg_load_shapes() {
  local line name re red
  SG_SHAPE_NAMES=()
  SG_SHAPE_RES=()
  SG_SHAPE_RED=()
  SG_SHAPES_RE=""
  sg_read_lines "$SG_PATTERNS/credential-shapes.txt"
  for line in ${SG_LINES[@]+"${SG_LINES[@]}"}; do
    name=${line%%$'\t'*}
    re=${line#*$'\t'}
    if [ "$name" = "$line" ] || [ -z "$re" ]; then continue; fi
    red=$re
    case $re in
    *$'\t'*)
      red=${re#*$'\t'}
      re=${re%%$'\t'*}
      ;;
    esac
    SG_SHAPE_NAMES[${#SG_SHAPE_NAMES[@]}]=$name
    SG_SHAPE_RES[${#SG_SHAPE_RES[@]}]=$re
    SG_SHAPE_RED[${#SG_SHAPE_RED[@]}]=$red
    if [ -n "$SG_SHAPES_RE" ]; then SG_SHAPES_RE="$SG_SHAPES_RE|$re"; else SG_SHAPES_RE=$re; fi
  done
  return 0
}

# Which credential shapes occur in TEXT? Sets SG_SHAPE_HITS (comma-separated names, each once).
# Case-sensitive. The matched values stay in this process and are never printed.
sg_scan_shapes() {
  local t=$1 i=0 n=${#SG_SHAPE_RES[@]} names
  SG_SHAPE_HITS=""
  shopt -u nocasematch
  if [ "${#t}" -gt "$SG_BIG" ]; then
    names=$(printf '%s' "$t" | SG_AWK_SHAPES="$(sg_shape_table detect)" awk 'BEGIN { RS = "\001" }
      { n = split(ENVIRON["SG_AWK_SHAPES"], L, "\n")
        for (k = 1; k <= n; k++) { if (L[k] == "") continue; split(L[k], P, "\t"); if (match($0, P[2])) out = out (out == "" ? "" : ", ") P[1] }
        print out }')
    SG_SHAPE_HITS=$names
  else
    while [ "$i" -lt "$n" ]; do
      if [[ $t =~ ${SG_SHAPE_RES[i]} ]]; then
        if [ -n "$SG_SHAPE_HITS" ]; then SG_SHAPE_HITS="$SG_SHAPE_HITS, ${SG_SHAPE_NAMES[i]}"; else SG_SHAPE_HITS=${SG_SHAPE_NAMES[i]}; fi
      fi
      i=$((i + 1))
    done
  fi
  if [ -n "$SG_SHAPE_HITS" ]; then return 0; fi
  return 1
}

# name<TAB>regex lines for the parsers: $1 = detect (POSIX ERE) or redact (jq/Python regex).
sg_shape_table() {
  local i=0 n=${#SG_SHAPE_RES[@]} out=""
  while [ "$i" -lt "$n" ]; do
    if [ "$1" = redact ]; then
      out="$out${SG_SHAPE_NAMES[i]}"$'\t'"${SG_SHAPE_RED[i]}"$'\n'
    else
      out="$out${SG_SHAPE_NAMES[i]}"$'\t'"${SG_SHAPE_RES[i]}"$'\n'
    fi
    i=$((i + 1))
  done
  printf '%s' "$out"
}
