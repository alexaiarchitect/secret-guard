#!/usr/bin/env bash
# shellcheck disable=SC2016 # $ in single-quoted text is literal on purpose (regexes, jq programs, advice)
# secret-guard PostToolUse hook (matcher Write|Edit|NotebookEdit|Bash|PowerShell|Grep).
#
# After Write/Edit/NotebookEdit: scans the written file on disk for high-confidence credential shapes
# (hooks/patterns/credential-shapes.txt). On a hit it returns decision "block" with the file, line number and
# pattern NAME (never the value), telling Claude to move the value to an environment variable or keychain entry.
# After Bash/PowerShell: if stdout or stderr contain credential shapes, returns updatedToolOutput in the documented
# Bash shape {stdout, stderr, interrupted, isImage} (other fields kept) with each match replaced by
# [REDACTED:<pattern-name>:<length> chars], plus additionalContext saying a value was redacted.
# After Grep: the tool response is {mode, numFiles, filenames, content, numLines, totalLines} (observed on Claude
# Code 2.1.332), with "file:line:text" lines in content. Lines from a secret file (.env, keys, ...) are withheld and
# credential shapes redacted, returned as updatedToolOutput with the same shape. This backs up the PreToolUse
# exclusion glob.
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

SG_JQ_REDACT='
def red($p): if type == "string"
  then reduce $p[] as $x (.; gsub("(?<m>" + $x[1] + ")"; "[REDACTED:" + $x[0] + ":" + (.m | length | tostring) + " chars]"))
  else . end;
($a0 | split("\n") | map(select(length > 0) | split("\t"))) as $p
| .tool_response
| if type == "object" then
    {hookSpecificOutput: {hookEventName: "PostToolUse",
      updatedToolOutput: ((if has("stdout") then .stdout |= red($p) else . end) | (if has("stderr") then .stderr |= red($p) else . end)),
      additionalContext: $a1}}
  else {decision: "block", reason: $a1} end'

SG_PY_REDACT='
import json, re, sys
d = json.loads(sys.stdin.buffer.read().decode("utf-8"))
pats = [l.split("\t", 1) for l in sys.argv[1].split("\n") if "\t" in l]
def red(s):
    if not isinstance(s, str):
        return s
    for name, rx in pats:
        s = re.sub(rx, lambda m, n=name: "[REDACTED:%s:%d chars]" % (n, len(m.group(0))), s)
    return s
r = d.get("tool_response")
if isinstance(r, dict):
    r = dict(r)
    for k in ("stdout", "stderr"):
        if k in r:
            r[k] = red(r[k])
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": r, "additionalContext": sys.argv[2]}}
else:
    out = {"decision": "block", "reason": sys.argv[2]}
print(json.dumps(out, separators=(",", ":")))
'

redact_output() {
  local all="$SG_RESP_STDOUT"$'\n'"$SG_RESP_STDERR" table msg
  if [ "$SG_RESP_TYPE" = string ]; then
    if [ "$SG_PARSER" = jq ]; then
      all=$(printf '%s' "$SG_INPUT" | jq -r '.tool_response | gsub("\u0000"; "\n")')
    else
      all=$(printf '%s' "$SG_INPUT" | "$SG_PY" -I -c 'import json,sys; print(json.load(sys.stdin)["tool_response"].replace("\x00", "\n"))')
    fi
  fi
  if ! sg_scan_shapes "$all" redact; then return 0; fi
  table=$(sg_shape_table redact)
  msg="secret-guard redacted output shaped like a credential ($SG_SHAPE_HITS) from this $SG_TOOL result; Claude was not shown the value. Do not try to print it again. If it is a real credential, tell the user to rotate it, and refer to secrets by variable NAME in later commands."
  if [ "$SG_PARSER" = jq ]; then
    printf '%s' "$SG_INPUT" | jq -c --arg a0 "$table" --arg a1 "$msg" "$SG_JQ_REDACT"
  else
    printf '%s' "$SG_INPUT" | "$SG_PY" -I -c "$SG_PY_REDACT" "$table" "$msg"
  fi
  sg_exit 0
}

# Grep: one pass in the parser (linear time on any output size). Each line's file part ("file:N:" or context
# "file-N-") is checked against the blocked-path patterns (allowed patterns set aside first, case-insensitive);
# matching lines are withheld, then credential shapes are redacted. Prints nothing when nothing changed.
# jq part: the lines were already attributed by awk (SG_AWK_GREP, linear time, regexes compiled once); jq only
# redacts credential shapes and builds the JSON. $out arrives on a file descriptor (no temporary file, no ARG_MAX).
SG_JQ_GREP='
def red($p): reduce $p[] as $x (.; gsub("(?<m>" + $x[1] + ")"; "[REDACTED:" + $x[0] + ":" + (.m | length | tostring) + " chars]"));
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
pats = [l.split("\t", 1) for l in sys.argv[1].split("\n") if "\t" in l]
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
    out = re.sub(rx, lambda m, n=name: "[REDACTED:%s:%d chars]" % (n, len(m.group(0))), out)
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
  table=$(sg_shape_table redact)
  msg="secret-guard removed secret values from this Grep result. Do not try to read them another way; refer to secrets by environment variable NAME. To search code, pass a path such as src/ or a glob such as *.ts."
  if [ "$SG_PARSER" = python ]; then
    printf '%s' "$SG_INPUT" | "$SG_PY" -I -c "$SG_PY_GREP" "$table" "$msg" "$SG_RE_ALLOW" "$SG_RE_BLOCK_PATH" "$whole"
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
  redact_output
  ;;
esac
sg_exit 0
