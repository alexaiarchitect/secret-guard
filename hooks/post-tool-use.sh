#!/usr/bin/env bash
# shellcheck disable=SC2016 # $ in single-quoted text is literal on purpose (regexes, jq programs, advice)
# secret-guard PostToolUse hook (matcher Write|Edit|NotebookEdit|Bash|PowerShell|Grep|Read|mcp__.*).
#
# After Write/Edit/NotebookEdit: scans the written file on disk for high-confidence credential shapes
# (hooks/patterns/credential-shapes.txt). On a hit it returns decision "block" with the file, line number and
# pattern NAME (never the value), telling Claude to move the value to an environment variable or keychain entry.
# After Bash/PowerShell: if stdout or stderr contain credential shapes, returns updatedToolOutput in the documented
# Bash shape {stdout, stderr, interrupted, isImage} (other fields kept) with each match replaced by
# [REDACTED:<pattern-name>:<length> chars], plus additionalContext saying a value was redacted.
# After Grep: the tool response is {mode, numFiles, filenames, content, numLines, totalLines} (observed on Claude
# Code 2.1.332), with "file:line:text" lines in content. Lines from a secret file (.env, keys, ...) are withheld and
# credential shapes and secret-named assignments (DB_PASSWORD=...) redacted, returned as updatedToolOutput with the
# same shape. This backs up the PreToolUse exclusion glob. Bash and PowerShell output gets the assignment redaction
# too.
# After Read: credential shapes and URL credentials in file.content are redacted ({type: "text", file: {...}}, the
# shape verified live on Claude Code 2.1.341; every other key is kept). After an MCP tool: the same in the text of
# each {type: "text"} item of the content array. Read and MCP output gets no assignment redaction (a config file
# Claude reads on purpose would lose too much).
# The tool has already run; this limits what Claude sees, it does not undo the action.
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

SG_SELF=${BASH_SOURCE[0]}
case $SG_SELF in
*/*) SG_DIR=${SG_SELF%/*} ;;
*) SG_DIR=. ;;
esac
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
. "$SG_DIR/lib/common.sh"

sg_init
sg_parse
sg_enter_cwd
sg_load_shapes

MAX_BYTES=1048576
RE_FIXTURE='(^|/)(tests?|specs?|__tests__|fixtures?|testdata|test-data|mocks?|examples?)/|[._-](test|spec)\.[A-Za-z0-9]+$|_test\.[A-Za-z0-9]+$'
RE_FAKE='FAKE|DEMO_ONLY|EXAMPLE|DUMMY'

# Is PATH covered by the allowed_paths option?
allowed_path() {
  local p=$1 g
  sg_split_list "${CLAUDE_PLUGIN_OPTION_ALLOWED_PATHS:-}"
  for g in ${SG_LIST[@]+"${SG_LIST[@]}"}; do
    sg_glob_ere "$g"
    if [[ $p =~ (^|/)$SG_ERE$ ]] || [[ $p =~ (^|/)$SG_ERE/ ]]; then return 0; fi
  done
  return 1
}

scan_file() {
  local p=$1 size hits line num text i n val found="" count=0 fixture=0
  p=${p//\\//}
  if [ ! -f "$p" ]; then return 0; fi
  if allowed_path "$p"; then return 0; fi
  size=$(wc -c <"$p" | tr -d '[:space:]')
  if [ -z "$size" ] || [ "$size" -gt "$MAX_BYTES" ]; then return 0; fi
  if [[ $p =~ $RE_FIXTURE ]]; then fixture=1; fi
  # -I skips binary files; the matching lines stay inside this process and are never printed
  hits=$(LC_ALL=C grep -nIE -e "$SG_SHAPES_RE" -- "$p" 2>/dev/null | head -n 200 || true)
  if [ -z "$hits" ]; then return 0; fi
  n=${#SG_SHAPE_RES[@]}
  local IFS=$'\n'
  local -a lines
  # shellcheck disable=SC2206 # one grep hit per line; globbing is off
  lines=($hits)
  unset IFS
  for line in ${lines[@]+"${lines[@]}"}; do
    num=${line%%:*}
    text=${line#*:}
    i=0
    while [ "$i" -lt "$n" ]; do
      # redact-only shapes (credentials in URLs) are redacted from output but do not block a written file
      if [ "${SG_SHAPE_SCOPE[i]}" = all ] && [[ $text =~ ${SG_SHAPE_RES[i]} ]]; then
        val=${BASH_REMATCH[0]}
        if [ "$fixture" -eq 1 ] && [[ $val =~ $RE_FAKE ]]; then
          i=$((i + 1))
          continue
        fi
        count=$((count + 1))
        if [ "$count" -le 5 ]; then
          found="${found:+$found; }line $num: ${SG_SHAPE_NAMES[i]}"
        fi
      fi
      i=$((i + 1))
    done
  done
  if [ "$count" -eq 0 ]; then return 0; fi
  if [ "$count" -gt 5 ]; then found="$found; and $((count - 5)) more"; fi
  sg_emit_post_block "secret-guard: ${p} now contains a value shaped like a credential ($found). Move the value out of the file: read it from an environment variable or the system keychain and refer to it by NAME (for example os.environ[\"GITHUB_TOKEN\"] or process.env.GITHUB_TOKEN). Do not print or repeat the value. If it is a real credential, tell the user to rotate it. If it is a deliberate test fixture, mark it as fake (for example include FAKE in the value) or add the path to the secret-guard allowed_paths option."
  sg_exit 0
}

# Redaction, one parser pass. $mode says which part of tool_response is rewritten, so the result keeps the tool's
# exact output shape (Claude Code silently ignores an updatedToolOutput of another shape: verified live on 2.1.341
# for Read):
#   shell  Bash, PowerShell: stdout and stderr of {stdout, stderr, interrupted, isImage, ...}
#   read   Read: file.content of {type: "text", file: {filePath, content, numLines, startLine, totalLines}}
#   mcp    MCP tools: the text of each {type: "text", text} item of the content array
# Every other key is kept as it is. A value of another shape cannot be rewritten safely: the call is then answered
# with a block decision (the reason tells Claude a credential-shaped value was in the output). A string leaf over
# 1 MB is left as it is. Nothing is printed when nothing changed.
SG_JQ_REDACT='
def red1($x): gsub("(?<k>" + $x[1] + ")(?<m>" + $x[2] + ")"; (.k // "") + "[REDACTED:" + $x[0] + ":" + (.m | length | tostring) + " chars]");
# in blocks of 64 lines (gsub over a whole large output is quadratic in jq: each match slices the whole string): a
# block is rewritten only when the combined pattern finds something in it; the private-key block, which spans lines, is redacted over the whole text
def red($p): if type == "string" and length <= 1048576
  then ([$p[] | select(.[0] != "private-key-block")]) as $l
  | ([$l[] | "(?:" + .[1] + ")(?:" + .[2] + ")"] | join("|")) as $any
  | (if ($l | length) > 0 then split("\n") | . as $ls
      | [range(0; $ls | length; 64) | $ls[.:. + 64] | join("\n") | if test($any) then reduce $l[] as $x (.; red1($x)) else . end]
      | join("\n") else . end)
  | (if contains("PRIVATE KEY") then reduce ($p[] | select(.[0] == "private-key-block")) as $x (.; red1($x)) else . end)
  else . end;
($a0 | split("\n") | map(select(length > 0) | split("\t"))) as $p
| .tool_response as $r
| (if $mode == "shell" then
     (if ($r | type) == "object" then $r | (if has("stdout") then .stdout |= red($p) else . end) | (if has("stderr") then .stderr |= red($p) else . end) else null end)
   elif $mode == "read" then
     (if ($r | type) == "object" and $r.type == "text" and ($r.file | type) == "object" and ($r.file.content | type) == "string"
      then $r | .file.content |= red($p) else null end)
   else
     (if ($r | type) == "array" then $r | map(if type == "object" and .type == "text" and (.text | type) == "string" then .text |= red($p) else . end) else null end)
   end) as $new
| if $new == null then {decision: "block", reason: $a1}
  elif $new == $r then empty
  else {hookSpecificOutput: {hookEventName: "PostToolUse", updatedToolOutput: $new, additionalContext: $a1}} end'

SG_PY_REDACT='
import json, re, sys
d = json.loads(sys.stdin.buffer.read().decode("utf-8"))
pats = []
for l in sys.argv[1].split("\n"):
    f = l.split("\t", 2)
    if len(f) == 3:
        pats.append((f[0], re.compile("(?P<k>" + f[1] + ")(?P<m>" + f[2] + ")")))
mode = sys.argv[3]
def red(s):
    if not isinstance(s, str) or len(s) > 1048576:
        return s
    for name, rx in pats:
        s = rx.sub(lambda m, n=name: (m.group("k") or "") + "[REDACTED:%s:%d chars]" % (n, len(m.group("m"))), s)
    return s
r = d.get("tool_response")
new = None
if mode == "shell":
    if isinstance(r, dict):
        new = dict(r)
        for k in ("stdout", "stderr"):
            if k in new:
                new[k] = red(new[k])
elif mode == "read":
    f = r.get("file") if isinstance(r, dict) else None
    if r.get("type") == "text" if isinstance(r, dict) else False:
        if isinstance(f, dict) and isinstance(f.get("content"), str):
            new = dict(r)
            new["file"] = dict(f)
            new["file"]["content"] = red(f["content"])
else:
    if isinstance(r, list):
        new = []
        for x in r:
            if isinstance(x, dict) and x.get("type") == "text" and isinstance(x.get("text"), str):
                x = dict(x)
                x["text"] = red(x["text"])
            new.append(x)
if new is None:
    out = {"decision": "block", "reason": sys.argv[2]}
elif new == r:
    sys.exit(0)
else:
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": new, "additionalContext": sys.argv[2]}}
print(json.dumps(out, separators=(",", ":")))
'

# Redaction runs in Python whenever python3 works, even when jq parsed the input: Python's re.sub is linear on large
# output, while jq's gsub grows quadratically with the text (a 5,000-line log took seconds). Without python3, jq
# redacts line by line. Sets REDACT_WITH (jq, or the python3 command).
redact_engine() {
  REDACT_WITH=jq
  if [ "$SG_PARSER" = python ]; then
    REDACT_WITH=$SG_PY
  elif command -v python3 >/dev/null 2>&1 && python3 -I -c '' >/dev/null 2>&1; then
    REDACT_WITH=python3
  fi
}

# $1 = shell (Bash, PowerShell: every shape, the assignment shape included) or output (Read, MCP: credential shapes
# and URL credentials only).
redact_output() {
  local scope=$1 all table msg mode
  case $SG_TOOL in
  Read) mode="read" ;;
  mcp__*) mode=mcp ;;
  *) mode=shell ;;
  esac
  if [ "$mode" = shell ]; then
    all="$SG_RESP_STDOUT"$'\n'"$SG_RESP_STDERR"
    if [ "$SG_RESP_TYPE" = string ]; then
      if [ "$SG_PARSER" = jq ]; then
        all=$(printf '%s' "$SG_INPUT" | jq -r '.tool_response | gsub("\u0000"; "\n")')
      else
        all=$(printf '%s' "$SG_INPUT" | "$SG_PY" -I -c 'import json,sys; print(json.load(sys.stdin)["tool_response"].replace("\x00", "\n"))')
      fi
    fi
  else
    all=$SG_RESP_TEXT
  fi
  if ! sg_scan_shapes "$all" "$scope"; then return 0; fi
  table=$(sg_shape_table "$scope")
  msg="secret-guard redacted output shaped like a credential ($SG_SHAPE_HITS) from this $SG_TOOL result; Claude was not shown the value. Do not try to print it again. If it is a real credential, tell the user to rotate it, and refer to secrets by variable NAME in later commands."
  redact_engine
  if [ "$REDACT_WITH" = jq ]; then
    printf '%s' "$SG_INPUT" | jq -c --arg a0 "$table" --arg a1 "$msg" --arg mode "$mode" "$SG_JQ_REDACT"
  else
    printf '%s' "$SG_INPUT" | "$REDACT_WITH" -I -c "$SG_PY_REDACT" "$table" "$msg" "$mode"
  fi
  sg_exit 0
}

# Grep: one pass in the parser (linear time on any output size). Each line's file part ("file:N:" or context
# "file-N-") is checked against the blocked-path patterns (allowed patterns set aside first, case-insensitive);
# matching lines are withheld, then credential shapes are redacted. Prints nothing when nothing changed.
# jq part: the lines were already attributed by awk (SG_AWK_GREP, linear time, regexes compiled once); jq only
# redacts credential shapes and builds the JSON. $out arrives on a file descriptor (no temporary file, no ARG_MAX).
SG_JQ_GREP='
def red1($x): gsub("(?<k>" + $x[1] + ")(?<m>" + $x[2] + ")"; (.k // "") + "[REDACTED:" + $x[0] + ":" + (.m | length | tostring) + " chars]");
# in blocks of 64 lines (gsub over a whole large output is quadratic in jq: each match slices the whole string): a
# block is rewritten only when the combined pattern finds something in it; the private-key block, which spans lines, is redacted over the whole text
def red($p): if type == "string" and length <= 1048576
  then ([$p[] | select(.[0] != "private-key-block")]) as $l
  | ([$l[] | "(?:" + .[1] + ")(?:" + .[2] + ")"] | join("|")) as $any
  | (if ($l | length) > 0 then split("\n") | . as $ls
      | [range(0; $ls | length; 64) | $ls[.:. + 64] | join("\n") | if test($any) then reduce $l[] as $x (.; red1($x)) else . end]
      | join("\n") else . end)
  | (if contains("PRIVATE KEY") then reduce ($p[] | select(.[0] == "private-key-block")) as $x (.; red1($x)) else . end)
  else . end;
($a0 | split("\n") | map(select(length > 0) | split("\t"))) as $p
| (.tool_response.content // "") as $c
| ($out | red($p)) as $r
| if $nw == "0" and $r == $out then empty else
    # $out lost a trailing newline in the shell: restore it so only withheld or redacted parts differ
    ($r + (if ($c | endswith("\n")) and (($r | endswith("\n")) | not) then "\n" else "" end)) as $o |
    {hookSpecificOutput: {hookEventName: "PostToolUse",
      updatedToolOutput: (.tool_response | .content = $o),
      additionalContext: ($a1 + (if $nw != "0" then " (" + $nw + " line(s) from secret files withheld)" else "" end))}}
  end'

# Withhold lines whose file part ("file:N:" or context "file-N-") is a blocked path. Streams the lines; the last
# output line is the count of withheld lines.
SG_AWK_GREP='BEGIN { a = tolower(ENVIRON["SG_AWK_ALLOW"]); b = tolower(ENVIRON["SG_AWK_BLOCK"]); nw = 0 }
function hit(f) {
  if (f == "" || b == "") return 0
  f = tolower(f)
  gsub(/\\/, "/", f)
  if (a != "") gsub(a, " ", f)
  return match(f, b)
}
{
  l = $0
  f1 = ""
  f2 = ""
  if (match(l, /^[^:]*:/)) f1 = substr(l, 1, RLENGTH - 1)
  if (match(l, /^[^:]*-[0-9]+-/)) { f2 = substr(l, 1, RLENGTH); sub(/-[0-9]+-$/, "", f2) }
  if (hit(f1) || hit(f2)) { nw++; l = "[secret-guard withheld a line from a secret file]" }
  print l
}
END { printf "%d", nw }'

SG_PY_GREP='
import json, re, sys
d = json.loads(sys.stdin.buffer.read().decode("utf-8"))
pats = []
for l in sys.argv[1].split("\n"):
    f = l.split("\t", 2)
    if len(f) == 3:
        pats.append((f[0], re.compile("(?P<k>" + f[1] + ")(?P<m>" + f[2] + ")")))
allow = re.compile(sys.argv[3], re.I) if sys.argv[3] else None
block = re.compile(sys.argv[4], re.I) if sys.argv[4] else None
r = d.get("tool_response")
c = r.get("content") if isinstance(r, dict) else None
if not isinstance(c, str) or c == "":
    sys.exit(0)
def hit(f):
    if not f or block is None:
        return False
    f = f.replace("\\", "/")
    if allow is not None:
        f = allow.sub(" ", f)
    return block.search(f) is not None
rows, nw = [], 0
if len(sys.argv) > 5 and sys.argv[5] == "1":
    c_lines = []
    rows, nw = ["[secret-guard withheld this result: the search ran on a secret file]"], 1
else:
    c_lines = c.split("\n")
for l in c_lines:
    fs = []
    m = re.match(r"^([^:]*):", l)
    if m: fs.append(m.group(1))
    m = re.match(r"^([^:]*?)-[0-9]+-", l)
    if m: fs.append(m.group(1))
    if any(hit(f) for f in fs):
        nw += 1
        rows.append("[secret-guard withheld a line from a secret file]")
    else:
        rows.append(l)
out = "\n".join(rows)
for name, rx in pats:
    out = rx.sub(lambda m, n=name: (m.group("k") or "") + "[REDACTED:%s:%d chars]" % (n, len(m.group("m"))), out)
if out == c:
    sys.exit(0)
r = dict(r)
r["content"] = out
ctx = sys.argv[2] + (" (%d line(s) from secret files withheld)" % nw if nw else "")
print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": r, "additionalContext": ctx}}, separators=(",", ":")))
'

grep_output() {
  local table msg content res nw whole=0 k=0
  if [ "$SG_RESP_TYPE" != object ]; then return 0; fi
  sg_load_paths
  # a search of one secret file prints its lines without a file name: withhold the whole result
  while [ "$k" -lt "${#SG_KEYS[@]}" ]; do
    if [ "${SG_KEYS[k]}" = path ] && sg_path_hit "${SG_VALS[k]}" path; then whole=1; fi
    k=$((k + 1))
  done
  table=$(sg_shape_table shell)
  msg="secret-guard removed secret values from this Grep result. Do not try to read them another way; refer to secrets by environment variable NAME. To search code, pass a path such as src/ or a glob such as *.ts."
  redact_engine
  if [ "$REDACT_WITH" != jq ]; then
    printf '%s' "$SG_INPUT" | "$REDACT_WITH" -I -c "$SG_PY_GREP" "$table" "$msg" "$SG_RE_ALLOW" "$SG_RE_BLOCK_PATH" "$whole"
    sg_exit 0
  fi
  content=$(printf '%s' "$SG_INPUT" | jq -j '.tool_response.content // "" | strings | gsub("\u0000"; "\n")')
  if [ -z "$content" ]; then sg_exit 0; fi
  if [ "$whole" -eq 1 ]; then
    res="[secret-guard withheld this result: the search ran on a secret file]"
    nw=1
  else
    res=$(printf '%s' "$content" | SG_AWK_ALLOW=$SG_RE_ALLOW SG_AWK_BLOCK=$SG_RE_BLOCK_PATH awk "$SG_AWK_GREP")
    nw=${res##*$'\n'}
    res=${res%$'\n'*}
    if [ "$nw" = "$res" ]; then res=""; fi
  fi
  printf '%s' "$SG_INPUT" | jq -c --arg a0 "$table" --arg a1 "$msg" --arg nw "$nw" --rawfile out <(printf '%s' "$res") "$SG_JQ_GREP"
  sg_exit 0
}

case $SG_TOOL in
Grep)
  grep_output
  ;;
Write | Edit | MultiEdit | NotebookEdit)
  idx=0
  while [ "$idx" -lt "${#SG_KEYS[@]}" ]; do
    case ${SG_KEYS[idx]##*.} in
    file_path | notebook_path) scan_file "${SG_VALS[idx]}" ;;
    esac
    idx=$((idx + 1))
  done
  ;;
Bash | PowerShell)
  redact_output shell
  ;;
Read | mcp__*)
  redact_output output
  ;;
esac
sg_exit 0
