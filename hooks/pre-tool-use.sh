#!/usr/bin/env bash
# shellcheck disable=SC2016 # $ in single-quoted text is literal on purpose (regexes, jq programs, advice)
# secret-guard PreToolUse hook (matcher "*": every tool, MCP included).
#
# Denies tool calls that would put a secret into Claude's context: reading secret files (.env, keys, cloud and SSH
# credential stores), dumping the environment (env, printenv, export -p, set, declare -x, also inside $(...),
# backticks and after ; && || |), printing stored secrets (security -w, gh auth token, ...), and recursive searches
# that would sweep a secret file. Asks before edits to Claude Code settings files. Fails closed: any internal error
# exits 2, which blocks the call (hooks.json also sets onFailure "block").
#
# This is text matching, not a boundary: see tests/hook_cases/known_gaps.tsv. Deny rules and the sandbox are.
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
sg_load_paths
sg_load_shapes

# ---------------------------------------------------------------- command and code patterns

sg_load_cmd_patterns

RE_SETTINGS='(^|/)\.claude/settings(\.local)?\.json$|(^|/)managed-settings\.json$|(^|/)managed-settings\.d/|(^|/)managed-mcp\.json$'
RE_VARREF='\$(\{#?)?([Ee][Nn][Vv]:)?([A-Za-z_][A-Za-z0-9_]*)(:?\+)?'
SAFE_TEST='test -n "${NAME:+x}" && echo set'

DENY=""
ASK=""
GREP_EXCLUDE=""
# Negated globs the Grep tool gets when its search root holds secret files (space-separated, one per glob:
# verified live on Claude Code 2.1.332 that the Grep tool applies each).
# Shared list of secret file and folder names (hooks/patterns/sweep-names.txt): the sweep's candidates and the
# negated globs the Grep tool gets when its search root holds a secret file.
# Both are case-insensitive (macOS and Windows file systems are): find uses -iname/-ipath, and each letter of a
# Grep-tool glob becomes a [xX] class.
ci_glob() {
  local g=$1 out="" c lo=abcdefghijklmnopqrstuvwxyz up=ABCDEFGHIJKLMNOPQRSTUVWXYZ k i=0
  while [ "$i" -lt "${#g}" ]; do
    c=${g:i:1}
    case $c in
    [a-z])
      k=${lo%%"$c"*}
      out="${out}[$c${up:${#k}:1}]"
      ;;
    [A-Z])
      k=${up%%"$c"*}
      out="${out}[${lo:${#k}:1}$c]"
      ;;
    *) out="$out$c" ;;
    esac
    i=$((i + 1))
  done
  CI_GLOB=$out
}
GREP_NEG=""
sg_load_sweep_names
# the Grep-tool exclusion globs are built only when needed (ci_glob costs a few processes per name)
grep_neg_build() {
  local g
  GREP_NEG=""
  # ripgrep globs: a name without / matches at any depth; one with / is anchored to the search root unless it starts
  # with **/, so those get the prefix and are depth-independent too (no fixed number of levels)
  for g in ${SG_LINES_SWEEP[@]+"${SG_LINES_SWEEP[@]}"}; do
    g=${g%/}
    ci_glob "$g"
    case $g in
    */*) GREP_NEG="${GREP_NEG:+$GREP_NEG }!**/$CI_GLOB" ;;
    *) GREP_NEG="${GREP_NEG:+$GREP_NEG }!$CI_GLOB" ;;
    esac
  done
}
TOOL_LABEL=$SG_TOOL
if [ -z "$TOOL_LABEL" ]; then TOOL_LABEL=tool; fi

deny() {
  local r=$1 i=0 n=${#SG_SHAPE_RES[@]} guard
  if [ -n "$DENY" ]; then return 0; fi
  # names echoed in a reason come from the model: one shaped like a credential is masked
  while [ "$i" -lt "$n" ]; do
    guard=0
    while [[ $r =~ ${SG_SHAPE_RES[i]} ]] && [ "$guard" -lt 8 ]; do
      r=${r/"${BASH_REMATCH[0]}"/[withheld]}
      guard=$((guard + 1))
    done
    i=$((i + 1))
  done
  DENY=$r
  return 0
}

# Writing a secret file (Write/Edit of .env, echo X >> .env): not exposed, but not allowed either.
deny_write() {
  deny "secret-guard blocked this $TOOL_LABEL call: secret-guard does not let Claude write secret files such as $1. Ask the user to add the value themselves, or write a placeholder to a template such as .env.example instead."
}
ask() {
  if [ -z "$ASK" ]; then ASK=$1; fi
  return 0
}

deny_path() {
  local r
  printf -v r 'secret-guard blocked this %s call: it would expose %s, which holds secrets. Refer to a secret by its environment variable NAME instead; to check one is set, run: %s. A program can still load the file itself without printing it (for example node --env-file=.env app.js or docker run --env-file .env image). If %s holds no secrets, add it to the secret-guard allowed_paths option.' \
    "$TOOL_LABEL" "$1" "$SAFE_TEST" "$1"
  deny "$r"
}

deny_dump() {
  local r
  printf -v r 'secret-guard blocked this %s call: "%s" would print environment variable values. Refer to a variable by its NAME instead; to check it is set, run: %s; for its length, run: echo ${#NAME}.' \
    "$TOOL_LABEL" "$1" "$SAFE_TEST"
  deny "$r"
}

deny_printer() {
  local r
  printf -v r 'secret-guard blocked this %s call: "%s" prints a stored secret. Let the tool inject it at run time instead (for example op run -- <command>, doppler run -- <command>, or pipe it straight into --password-stdin), so the value never appears in output.' \
    "$TOOL_LABEL" "$1"
  deny "$r"
}

deny_var() {
  local r
  printf -v r 'secret-guard blocked this %s call: "%s" would print the value of %s. Use the variable inside the command that needs it (for example curl -H "Authorization: Bearer $%s"), check it with: %s, or show its length with: echo ${#%s}.' \
    "$TOOL_LABEL" "$1" "$2" "$2" "$SAFE_TEST" "$2"
  deny "$r"
}

deny_code() {
  local r
  if [ "$2" = "environment variables" ]; then
    printf -v r 'secret-guard blocked this %s call: inline %s code reads environment variables, and any interpreter one-liner that does so is blocked. Use these shell forms instead, which are allowed: %s (is it set) and echo ${#NAME} (its length).' \
      "$TOOL_LABEL" "$1" "$SAFE_TEST"
  else
    printf -v r 'secret-guard blocked this %s call: inline %s code reads %s. Refer to secrets by environment variable NAME; to check one is set, run: %s.' \
      "$TOOL_LABEL" "$1" "$2" "$SAFE_TEST"
  fi
  deny "$r"
}

# $1 the command, $2 the secret file found, $3 a ready command with exclusions (or empty), $4 1 for a quiet, count or
# list search (the reason then says why those are not exempt)
deny_sweep() {
  local r why=""
  if [ "${4-0}" = 1 ]; then
    why=" A count, a list of matching files or a yes/no answer over a secret file still reveals whether it holds a guessed value; to check that a name is defined, run: grep -q '^NAME=' .env."
  fi
  if [ -n "${3-}" ]; then
    printf -v r 'secret-guard blocked this %s call: "%s" would also search %s. Run instead: `%s` (it excludes the secret files found there), or search a narrower path such as src/.%s' \
      "$TOOL_LABEL" "$1" "$2" "$3" "$why"
  else
    printf -v r 'secret-guard blocked this %s call: "%s" would also search %s. Search a narrower path such as src/, or use plain git grep, which searches tracked files only.%s' \
      "$TOOL_LABEL" "$1" "$2" "$why"
  fi
  deny "$r"
}

deny_xargs() {
  if [ "${LIST_CONSUMER:-}" != "" ]; then
    deny "secret-guard blocked this $TOOL_LABEL call: a secret file name ($1) reaches \"$LIST_CONSUMER\", which reads the files named in its input or list file. Pass the files you need by name, or list a narrower path such as src/."
    return 0
  fi
  deny "secret-guard blocked this $TOOL_LABEL call: a secret file name ($1) reaches xargs on stdin, so \"xargs ${2:-<command>}\" would read it. Pass the files you need by name, or search a narrower path such as src/."
}

deny_other() {
  deny "secret-guard blocked this $TOOL_LABEL call: $1"
}

ask_settings() {
  ask "secret-guard: this $TOOL_LABEL call changes a Claude Code settings file (${1##*/}). Check that it does not remove deny rules, the sandbox or secret-guard's hooks before approving."
}

# ---------------------------------------------------------------- word checks

# ---------------------------------------------------------------- path normalisation (one step, before matching)
# The session directory and the home folder in every spelling a path may use: as given, physical (pwd -P), and with
# or without macOS's /private prefix (/tmp, /var, /etc are links into /private).
CWD_FORMS=()
HOME_FORMS=()
forms_for() {
  local d=$1 phys="" x here=$PWD
  FORMS_OUT=()
  d=${d%/}
  if [ -z "$d" ] || [ ! -d "$d" ]; then return 0; fi
  # the physical spelling without a subshell: cd -P there (builtin), read $PWD, come back
  if CDPATH='' cd -P -- "$d" 2>/dev/null; then
    phys=$PWD
    CDPATH='' cd -- "$here" || sg_fail "could not return to the session directory; blocking"
  fi
  if [ "$phys" = "$d" ]; then phys=""; fi
  for x in "$d" "$phys"; do
    if [ -z "$x" ]; then continue; fi
    FORMS_OUT[${#FORMS_OUT[@]}]=$x
    case $x in
    /private/*) FORMS_OUT[${#FORMS_OUT[@]}]=${x#/private} ;;
    /tmp/* | /var/* | /etc/* | /tmp | /var | /etc) FORMS_OUT[${#FORMS_OUT[@]}]=/private$x ;;
    esac
  done
  return 0
}
forms_for "$PWD"
CWD_FORMS=(${FORMS_OUT[@]+"${FORMS_OUT[@]}"})
forms_for "${HOME:-}"
HOME_FORMS=(${FORMS_OUT[@]+"${FORMS_OUT[@]}"})

# Normalise a path: $PWD/${PWD}/$(pwd) and ~/$HOME/${HOME} substituted, made absolute against the session directory,
# // and /./ collapsed, .. resolved lexically. Sets NORM_ABS, and NORM_REL (relative to the session directory) or
# NORM_HREL (relative to home) when the path lies inside one of them.
norm_path() {
  local p=$1 part f
  local -a parts stack
  p=${p//\\//}
  case $p in
  '$PWD' | '$PWD/'*) p=$CMD_BASE${p#\$PWD} ;;
  '${PWD}' | '${PWD}/'*) p=$CMD_BASE${p#\$\{PWD\}} ;;
  '~+' | '~+/'*) p=$CMD_BASE${p#\~+} ;;
  '~-' | '~-/'* | '$OLDPWD' | '$OLDPWD/'* | '${OLDPWD}' | '${OLDPWD}/'*)
    # the previous directory is unknown: keep only the part after it, as a relative path (secrets/x stays visible)
    case $p in
    */*) p=${p#*/} ;;
    *) p=. ;;
    esac
    ;;
  \~ | \~/*) p=${HOME:-/nonexistent}${p#\~} ;;
  '$HOME' | '$HOME/'*) p=${HOME:-/nonexistent}${p#\$HOME} ;;
  '${HOME}' | '${HOME}/'*) p=${HOME:-/nonexistent}${p#\$\{HOME\}} ;;
  esac
  case $p in
  /*) ;;
  *) p=$CMD_BASE/$p ;;
  esac
  local IFS=/
  # shellcheck disable=SC2206 # split on / only; globbing is off
  parts=($p)
  unset IFS
  stack=()
  for part in ${parts[@]+"${parts[@]}"}; do
    case $part in
    '' | .) ;;
    ..)
      if [ "${#stack[@]}" -gt 0 ]; then
        unset "stack[$((${#stack[@]} - 1))]"
        stack=(${stack[@]+"${stack[@]}"})
      fi
      ;;
    *) stack[${#stack[@]}]=$part ;;
    esac
  done
  IFS=/
  NORM_ABS="/${stack[*]-}"
  unset IFS
  NORM_REL=""
  NORM_HREL=""
  for f in ${CWD_FORMS[@]+"${CWD_FORMS[@]}"}; do
    if [ "$NORM_ABS" = "$f" ]; then NORM_REL=.; fi
    case $NORM_ABS in "$f"/*) NORM_REL=${NORM_ABS#"$f"/} ;; esac
  done
  if [ -z "$NORM_REL" ]; then
    for f in ${HOME_FORMS[@]+"${HOME_FORMS[@]}"}; do
      if [ "$NORM_ABS" = "$f" ]; then NORM_HREL=.; fi
      case $NORM_ABS in "$f"/*) NORM_HREL=${NORM_ABS#"$f"/} ;; esac
    done
  fi
  return 0
}

# The directory relative paths are resolved against: the session directory, moved by a literal cd/pushd earlier in
# the same command (cd src; cat ../secrets/x). After a cd whose target is not literal, CMD_BASE_UNKNOWN is set and
# relative arguments are also checked with their leading ./ and ../ removed.
CMD_BASE=$PWD
CMD_BASE_UNKNOWN=0

# Folder names that hold secrets: a bare word naming one (grep -r KEY .kube, cat secrets) counts as that folder.
is_secret_dir_name() {
  shopt -s nocasematch
  case ${1##*/} in
  secrets | .secrets | private | .ssh | .aws | .kube | .azure | .gnupg | .password-store | gcloud)
    shopt -u nocasematch
    return 0
    ;;
  esac
  shopt -u nocasematch
  return 1
}

# Copies made earlier in the same command: cp -R/rsync/ditto/mv of a folder holding secret files, an archive of one
# (tar cf FILE, zip -r FILE), or a printed secret piped into a consumer that writes a file (secret-tool ... |
# install /dev/stdin F). Each destination is "tainted": a later read of it, or of anything under it, is a read of
# the secrets. Paths are kept normalised and absolute, without macOS's /private prefix.
TAINT=()
TAINT_SHOW=()
taint_canon() {
  TAINT_C=$1
  case $TAINT_C in
  /private/tmp | /private/tmp/* | /private/var | /private/var/* | /private/etc | /private/etc/*) TAINT_C=${TAINT_C#/private} ;;
  esac
}
taint_add() {
  local w=${1#$'\005'}
  case $w in
  '' | /dev/* | - | *'$'*) return 0 ;;
  esac
  norm_path "$w"
  taint_canon "$NORM_ABS"
  if [ "$TAINT_C" = / ]; then return 0; fi
  if [ "${#TAINT[@]}" -lt 32 ]; then
    TAINT[${#TAINT[@]}]=$TAINT_C
    if [ -n "$NORM_REL" ] && [ "$NORM_REL" != . ]; then TAINT_SHOW[${#TAINT_SHOW[@]}]=$NORM_REL; else TAINT_SHOW[${#TAINT_SHOW[@]}]=$TAINT_C; fi
  fi
  return 0
}
# Is NORM_ABS (set by norm_path) a tainted path or under one? Sets SG_HIT.
taint_hit_norm() {
  local x k=0
  taint_canon "$NORM_ABS"
  for x in "${TAINT[@]}"; do
    case $TAINT_C in
    "$x" | "$x"/*)
      SG_HIT="${TAINT_SHOW[k]} (it holds a copy of secret files or of a stored secret, made earlier in this command)"
      return 0
      ;;
    esac
    k=$((k + 1))
  done
  return 1
}

# Blocked-path check after normalisation: the raw text, then the normalised form (relative to the session folder
# or home when inside one, else absolute). $2 = dir: a word that names a secret folder counts (readers and sweeps).
path_hit_any() {
  local w=$1 dir=${2-} t s2
  if sg_path_hit "$w" path; then return 0; fi
  if [ "$CMD_BASE_UNKNOWN" -eq 1 ]; then
    case $w in
    /* | \~* | '$'*) ;;
    *)
      s2=$w
      while :; do
        case $s2 in
        ./*) s2=${s2#./} ;;
        ../*) s2=${s2#../} ;;
        *) break ;;
        esac
      done
      if sg_path_hit "$s2" path || sg_path_hit "${s2%/}/" path; then return 0; fi
      ;;
    esac
  fi
  norm_path "$w"
  if [ -n "$NORM_REL" ]; then
    t=$NORM_REL
  elif [ -n "$NORM_HREL" ]; then
    # shellcheck disable=SC2088 # a literal ~/ prefix: the home-relative spelling the patterns know
    t="~/$NORM_HREL"
  else
    t=$NORM_ABS
  fi
  if [ "$t" != "$w" ] && sg_path_hit "$t" path; then return 0; fi
  if [ "${#TAINT[@]}" -gt 0 ] && taint_hit_norm; then return 0; fi
  if [ "$dir" = dir ] && { [ -d "$NORM_ABS" ] || is_secret_dir_name "$NORM_ABS"; }; then
    if sg_path_hit "${t%/}/" path; then return 0; fi
  fi
  return 1
}

# Does a shell word (or path) name a blocked file? Handles globs (expanded in the session directory), symlinks,
# directories, brace lists ({a,b}) and unresolved expansions (checked with the expansion removed:
# cat .e${Z}nv, cat "$(pwd)/.env"). Words with spaces are paths too ("my dir/.env").
arg_hit() {
  local w=$1 dir=${2-} glob=0 v tail
  case $w in
  $'\005'*)
    glob=1
    w=${w#?}
    ;;
  esac
  # A word with spaces is a path only when its tail (after the last space) names a blocked path, or it names an
  # existing file: "my dir/.env" and "a b.pem" are paths, "loads .env file" is prose.
  case $w in
  *[[:space:]]* | *$'\036'*)
    tail=${w##*[[:space:]]}
    tail=${tail##*$'\036'}
    if [ -n "$tail" ] && sg_path_hit "$tail" path; then return 0; fi
    if [ -e "$w" ] && path_hit_any "$w" "$dir"; then return 0; fi
    case $w in
    */*) if path_hit_any "$w" "$dir"; then return 0; fi ;;
    esac
    return 1
    ;;
  esac
  if path_hit_any "$w" "$dir"; then return 0; fi
  case $w in
  *'$'*)
    strip_expansions "$w"
    if [ "$STRIPPED" != "$w" ] && sg_path_hit "$STRIPPED" path; then return 0; fi
    ;;
  esac
  case $w in
  *'{'*','*'}'*)
    # a brace list too large to expand within the budget is not guessed at: it counts as a hit (deny)
    if [ "${#w}" -gt 1024 ]; then
      SG_HIT="a brace expansion too large to check"
      return 0
    fi
    BRACE_BUDGET=64
    if brace_hit "$w" 0; then return 0; fi
    ;;
  esac
  if [ "$glob" -eq 1 ]; then
    v=0
    glob_hit "$w" || v=$?
    if [ "$v" -eq 0 ]; then return 0; fi
    # not expanded (outside the session folder, or too deep): could the pattern match a secret name?
    if [ "$v" -eq 2 ] && glob_pattern_hit "$w"; then return 0; fi
    return 1
  fi
  if [ "${#w}" -gt 1024 ]; then return 1; fi
  if link_hit "$w"; then return 0; fi
  # a bare word that happens to name a directory ("kubectl get secrets") is not treated as a path
  case $w in
  */*) if [ -d "$w" ] && sg_path_hit "$w/" path; then return 0; fi ;;
  esac
  return 1
}

# Remove $NAME, ${...}, $1 and $() (a substitution placeholder) from a word. Sets STRIPPED.
strip_expansions() {
  local v=$1 guard=0 re='\$\{[^}]*\}|\$\(\)|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#?!$-]'
  while [[ $v =~ $re ]] && [ "$guard" -lt 32 ]; do
    v=${v/"${BASH_REMATCH[0]}"/}
    guard=$((guard + 1))
  done
  STRIPPED=$v
}

# Brace expansion of simple lists (cat .en{v,v.local}, cat .{env,foo}): every variant is checked.
brace_hit() {
  local w=$1 d=$2 pre list post item
  local -a items
  if [ "$d" -gt 3 ] || [ "$BRACE_BUDGET" -le 0 ]; then return 1; fi
  if ! [[ $w =~ ^(.*)\{([^{}]*,[^{}]*)\}(.*)$ ]]; then return 1; fi
  pre=${BASH_REMATCH[1]}
  list=${BASH_REMATCH[2]}
  post=${BASH_REMATCH[3]}
  local IFS=,
  # shellcheck disable=SC2206 # split the brace list on commas; globbing is off
  items=($list)
  unset IFS
  for item in ${items[@]+"${items[@]}"}; do
    BRACE_BUDGET=$((BRACE_BUDGET - 1))
    if sg_path_hit "$pre$item$post" path; then return 0; fi
    case $pre$item$post in
    *'{'*','*'}'*) if brace_hit "$pre$item$post" $((d + 1)); then return 0; fi ;;
    esac
  done
  return 1
}

# A path handed to an external command (find, readlink) must never be read as an option or a find expression:
# every relative name gets a ./ prefix (also so find prints ./secrets/x, which the folder patterns match).
# Sets SAFE_P.
safe_path() {
  SAFE_P=$1
  case $SAFE_P in
  /* | ./* | ../* | . | ..) ;;
  *) SAFE_P=./$SAFE_P ;;
  esac
}

# Symlinks anywhere in a path: the last component (envlink -> .env), any directory on the way (cfgdir -> secrets, so
# cfgdir/x is secrets/x) and chains of them (s1 -> s0 -> secrets, e0 -> d/envlink -> .env). Only builtin tests run
# unless a component is a link; then the path is resolved the way the kernel does it: the directory part with a
# builtin cd -P (every link in it, chains included), the last component with readlink, repeated for a link to a
# link. Each spelling met on the way is checked like any path. More than 16 links is denied (a loop, or a chain
# too long to follow). A link whose target does not exist yet is checked by its target name.
link_hit() {
  local w=$1 t pre="" rest comp found=0 cur dir base phys here n=0
  case $w in
  \~/*) if [ -n "${HOME:-}" ]; then w="$HOME/${w#\~/}"; fi ;;
  esac
  if [ -z "$w" ] || [ "${#w}" -gt 1024 ]; then return 1; fi
  if [ -L "$w" ]; then
    found=1
  else
    case $w in
    */*) ;;
    *) return 1 ;;
    esac
    rest=$w
    case $rest in /*) pre=/ && rest=${rest#/} ;; esac
    while [[ $rest == */* ]]; do
      comp=${rest%%/*}
      rest=${rest#*/}
      if [ -z "$comp" ] || [ "$comp" = . ]; then continue; fi
      case $pre in
      '' | */) pre=$pre$comp ;;
      *) pre=$pre/$comp ;;
      esac
      if [ -L "$pre" ]; then
        found=1
        break
      fi
    done
  fi
  if [ "$found" -eq 0 ]; then return 1; fi
  here=$PWD
  cur=$w
  while :; do
    n=$((n + 1))
    if [ "$n" -gt 16 ]; then
      SG_HIT="$w (a chain of more than 16 symbolic links)"
      return 0
    fi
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
      CDPATH='' cd -- "$here" || sg_fail "could not return to the session directory; blocking"
    fi
    if [ -z "$phys" ]; then
      # the folder cannot be entered: a dangling link (check where it points) or a loop (deny)
      while [ -L "$dir" ]; do
        n=$((n + 1))
        if [ "$n" -gt 16 ]; then
          SG_HIT="$w (a chain of more than 16 symbolic links)"
          return 0
        fi
        safe_path "$dir"
        t=$(readlink "$SAFE_P" 2>/dev/null || true)
        if [ -z "$t" ]; then break; fi
        case $t in
        /*) dir=$t ;;
        *) case $dir in */*) dir=${dir%/*}/$t ;; *) dir=$t ;; esac ;;
        esac
        if path_hit_any "$dir/$base" || path_hit_any "${dir%/}/" dir; then
          SG_HIT="$w (through a symbolic link)"
          return 0
        fi
      done
      # the folder does not exist (yet): check the spelling as it is
      if path_hit_any "$cur"; then
        SG_HIT="$w (through a symbolic link)"
        return 0
      fi
      return 1
    fi
    cur=${phys%/}/$base
    case $base in '' | . | ..) cur=${phys%/}/$base ;; esac
    if path_hit_any "$cur" || { [ -d "$cur" ] && path_hit_any "${cur%/}/" dir; }; then
      SG_HIT="$w (through a symbolic link)"
      return 0
    fi
    if [ ! -L "$cur" ]; then return 1; fi
    safe_path "$cur"
    t=$(readlink "$SAFE_P" 2>/dev/null || true)
    if [ -z "$t" ]; then return 1; fi
    case $t in
    /*) cur=$t ;;
    *) cur=${phys%/}/$t ;;
    esac
    if sg_path_hit "$t" path; then
      SG_HIT="$w (through a symbolic link)"
      return 0
    fi
  done
}

SG_DOTGLOB=0
# zsh and extglob patterns the tokenizer does not model: an alternation X(a|b)Y or X@(a|b)Y is checked as XaY and XbY,
# and a glob qualifier such as *env(D) as the glob *env with dot-matching on. Quoted text is left out (a ( inside
# quotes is not a pattern). A command that turns dot-matching on (dotglob, GLOBIGNORE, globdots) sets SG_DOTGLOB for
# glob_hit and glob_pattern_hit.
zsh_glob_check() {
  local t=$1 re m pre inner post alt k=0 v
  local -a alts
  shopt -s nocasematch
  if [[ $t =~ dotglob|globignore|glob_?dots ]]; then SG_DOTGLOB=1; fi
  shopt -u nocasematch
  case $t in *'('*) ;; *) return 0 ;; esac
  case $t in *"'"* | *'"'*) t=$(printf '%s' "$t" | sed -e "s/'[^']*'//g" -e 's/"[^"]*"//g') ;; esac
  re='([^][:space:];&|<>()$=`]+)[@+!?*]?\(([^()]*)\)([^][:space:];&|<>()]*)'
  # long text (a heredoc, a script): find the candidates in one grep pass (bash regex is slow on long strings), then
  # take each one apart below
  if [ "${#t}" -gt "$SG_BIG" ]; then
    t=$(printf '%s' "$t" | grep -oE "$re" 2>/dev/null | head -n 16 | tr '\n' ' ') || t=""
  fi
  while [[ $t =~ $re ]] && [ "$k" -lt 16 ]; do
    k=$((k + 1))
    m=${BASH_REMATCH[0]}
    pre=${BASH_REMATCH[1]}
    inner=${BASH_REMATCH[2]}
    post=${BASH_REMATCH[3]}
    t=${t/"$m"/ }
    if [ -z "$inner" ]; then continue; fi
    alts=()
    case $inner in
    *'|'*)
      local IFS='|'
      # shellcheck disable=SC2206 # split the alternatives on |; globbing is off
      alts=($inner)
      unset IFS
      ;;
    *)
      # a qualifier: the glob before it, with dot-matching
      SG_DOTGLOB=1
      alts=("")
      ;;
    esac
    for alt in ${alts[@]+"${alts[@]}"}; do
      # with and without a trailing extglob operator (@ + ! ? *) on the part before the (
      for v in "$pre$alt$post" "${pre%[@+!?*]}$alt$post"; do
        case $v in *[*?[]*) v=$'\005'$v ;; esac
        if arg_hit "$v"; then
          deny_path "$SG_HIT"
          return 0
        fi
      done
    done
  done
  return 0
}

# Expand a glob the way the shell would, but only inside the session directory: relative patterns without ..,
# at most three path components, at most 500 results. Anything else is checked as literal text only.
glob_hit() {
  local pat=$1 f k=0 slashes
  case $pat in
  /* | \~* | *..* | '$'*) return 2 ;;
  esac
  slashes=${pat//[!\/]/}
  if [ "${#slashes}" -gt 2 ]; then return 2; fi
  local IFS=
  local -a ex
  set +f
  shopt -s nullglob
  # the command turned on dot-matching (shopt -s dotglob, GLOBIGNORE, zsh globdots or a (D) qualifier): so do we
  if [ "$SG_DOTGLOB" -eq 1 ]; then shopt -s dotglob; fi
  # shellcheck disable=SC2206 # deliberate glob expansion of the pattern, without word splitting (IFS is empty)
  ex=($pat)
  shopt -u nullglob dotglob
  set -f
  # bash 3.2 joins ${a[@]+"${a[@]}"} when IFS is empty: restore it before iterating
  unset IFS
  for f in ${ex[@]+"${ex[@]}"}; do
    k=$((k + 1))
    if [ "$k" -gt 500 ]; then break; fi
    if sg_path_hit "$f" path; then return 0; fi
    if link_hit "$f"; then return 0; fi
    if [ -d "$f" ] && sg_path_hit "$f/" path; then return 0; fi
  done
  return 1
}

# Without touching the file system: could this glob match a secret path? Its last components are matched, one by one,
# against example secret paths (a component pattern that does not start with a dot cannot match a dotfile, as in the
# shell). ~/.aw?/credential?, ~/.s*/i*, */*/*/*/.en? all can.
GLOB_PROBES=".env .env.local .env_prod .envrc prod.env id_rsa id_dsa id_ecdsa id_ed25519 x.pem x.key x.p12 x.pfx x.jks
x.keystore x.tfvars x.tfstate .netrc _netrc .npmrc .pypirc .pgpass .my.cnf .htpasswd .git-credentials .vault-token
credentials.json x-service-account.json .claude.json .ssh/x .aws/credentials .kube/config .azure/x .gnupg/x
.password-store/x gcloud/x gh/hosts.yml op/x .docker/config.json .cargo/credentials .terraform.d/credentials.tfrc.json
.claude/.credentials.json secrets/x .secrets/x private/x .zsh_history .bash_history .psql_history .mysql_history
.python_history .node_repl_history"
glob_pattern_hit() {
  local pat=${1%/} probe g p k np ng ok
  local -a gc pc
  local IFS=/
  # shellcheck disable=SC2206 # split on / only; globbing is off
  gc=($pat)
  unset IFS
  ng=${#gc[@]}
  shopt -s nocasematch
  for probe in $GLOB_PROBES; do
    IFS=/
    # shellcheck disable=SC2206 # split on / only; globbing is off
    pc=($probe)
    unset IFS
    np=${#pc[@]}
    if [ "$ng" -lt "$np" ]; then continue; fi
    ok=1
    k=0
    while [ "$k" -lt "$np" ]; do
      g=${gc[ng - np + k]}
      p=${pc[k]}
      case $p in
      .*)
        case $g in
        .* | '['*) ;;
        *) if [ "$SG_DOTGLOB" -eq 0 ]; then ok=0; fi ;;
        esac
        ;;
      esac
      # shellcheck disable=SC2053 # g is a glob from the command line
      if [ "$ok" -eq 1 ] && ! [[ $p == $g ]]; then ok=0; fi
      if [ "$ok" -eq 0 ]; then break; fi
      k=$((k + 1))
    done
    if [ "$ok" -eq 1 ]; then
      shopt -u nocasematch
      SG_HIT="a secret file matching $1"
      return 0
    fi
  done
  shopt -u nocasematch
  return 1
}

# Does WORD expand a secret-named variable ($GITHUB_TOKEN, ${STRIPE_SECRET_KEY:0:4}, $env:API_KEY)?
# ${#NAME} (length) and ${NAME:+x} (presence) are fine. Sets VAR_HIT.
var_hit() {
  local rest=$1 m brace name plus guard=0 refs
  VAR_HIT=""
  # ${!name}: indirect expansion of a name that could not be resolved prints some variable's value
  case $rest in
  *'${!'[A-Za-z_]*)
    VAR_HIT="an indirectly named variable"
    return 0
    ;;
  esac
  if [ "${#rest}" -gt "$SG_BIG" ]; then
    # long text: collect the references in one grep pass, then check them here
    refs=$(printf '%s' "$rest" | grep -oE '\$(\{#?)?([Ee][Nn][Vv]:)?[A-Za-z_][A-Za-z0-9_]*(:?\+)?' | sort -u | head -n 200 || true)
    rest=${refs//$'\n'/ }
  fi
  shopt -s nocasematch
  while [[ $rest =~ $RE_VARREF ]] && [ "$guard" -lt 256 ]; do
    guard=$((guard + 1))
    m=${BASH_REMATCH[0]}
    brace=${BASH_REMATCH[1]}
    name=${BASH_REMATCH[3]}
    plus=${BASH_REMATCH[4]}
    rest=${rest#*"$m"}
    if [ "$brace" = "{#" ]; then continue; fi
    if [ "$brace" = "{" ] && [ -n "$plus" ]; then continue; fi
    if [ -n "$RE_SECRETNAME" ] && [[ $name =~ $RE_SECRETNAME ]]; then
      VAR_HIT=$name
      shopt -u nocasematch
      return 0
    fi
  done
  shopt -u nocasematch
  return 1
}

# Inline interpreter code: environment access or a secret path anywhere in it.
code_check() {
  local code=$1 lang=$2
  shopt -u nocasematch
  if [ "$lang" = jq ]; then
    if sg_match "$RE_JQCODE" "$code"; then deny_code jq "environment variables"; fi
    return 0
  fi
  if sg_match "$RE_CODE" "$code"; then
    deny_code "$lang" "environment variables"
    return 0
  fi
  if sg_path_hit "$code" text; then deny_code "$lang" "$SG_HIT"; fi
  return 0
}

is_shell() {
  case $1 in
  sh | bash | zsh | dash | ksh | mksh | fish | busybox) return 0 ;;
  esac
  return 1
}

is_interp() {
  case $1 in
  python | python[0-9]* | pypy* | node | nodejs | bun | deno | ruby | irb | perl | php | rscript | lua | luajit | osascript | tclsh) return 0 ;;
  esac
  return 1
}

# Commands that may name a secret file without reading its contents.
is_nonreader() {
  case $1 in
  ls | dir | ll | la | tree | test | '[' | '[[' | stat | file | touch | mkdir | rmdir | rm | unlink | chmod | chown | chgrp | \
    chflags | realpath | basename | dirname | du | df | which | whereis | hash | cd | pushd | popd | exit | return | \
    unset | alias | unalias | trap | wait | sleep | true | false | shift | ssh-add | ssh-keygen | trash | mktemp | \
    kill | jobs | export | local | declare | typeset | readonly | set | test-path | get-childitem | gci | get-item | gi | \
    remove-item | ri | del | erase | new-item | ni | set-location | sl | resolve-path | split-path | join-path) return 0 ;;
  type) if [ "$PS_MODE" -eq 0 ]; then return 0; fi ;;
  esac
  return 1
}

is_echo() {
  case $1 in
  echo | printf | print | write-output | write-host | echo.exe) return 0 ;;
  esac
  return 1
}

is_display() {
  if is_echo "$1"; then return 0; fi
  case $1 in
  cat | tee | less | more | head | tail | base64 | xxd | od | hexdump | strings | rev) return 0 ;;
  esac
  return 1
}

# Options whose value a program consumes without printing it (runtime injection: --env-file, -var-file, ...).
# kubectl create ... --from-env-file/--from-file with --dry-run or -o prints the values back: then those flags are
# not "consumed without printing" (CONSUME_OFF, set per command in segment()).
CONSUME_OFF=0
is_consume_flag() {
  if [ "$CONSUME_OFF" -eq 1 ]; then
    case $1 in
    --from-env-file | --from-file) return 1 ;;
    esac
  fi
  case $1 in
  --env-file | --kubeconfig | --key | --cert | --cacert | --key-file | --keyfile | --identity-file | --private-key | \
    --credentials-file | --var-file | -var-file | --secret | --ssh-key | --dotenv | --env-path | --from-env-file | \
    --from-file) return 0 ;;
  esac
  return 1
}

is_consume_assign() {
  if [ "$CONSUME_OFF" -eq 1 ]; then
    case $1 in
    --from-env-file=* | --from-file=*) return 1 ;;
    esac
  fi
  case $1 in
  --env-file=* | --kubeconfig=* | --key=* | --cert=* | --cacert=* | --key-file=* | --keyfile=* | --identity-file=* | \
    --private-key=* | --credentials-file=* | --var-file=* | -var-file=* | --secret=* | --ssh-key=* | --dotenv=* | --env-path=* | \
    --from-env-file=* | --from-file=*) return 0 ;;
  esac
  return 1
}

# Path-check the arguments of a command that reads what it is given. $1 = command base name, rest = words.
default_args() {
  local base=$1 skip=0 w joined
  shift
  # very long argument lists (cat with thousands of files): one linear check of the names, no per-word
  # glob, symlink or brace resolution (a documented limit)
  if [ "$#" -gt 256 ]; then
    for w in "$@"; do
      case $w in
      *[*?[\{\$~]* | $'\005'*)
        deny_other "too many arguments to check (over 256) with globs, braces, variables or ~ among them. Name fewer files, or search a narrower path."
        return 0
        ;;
      esac
      if [ -L "$w" ]; then
        deny_other "too many arguments to check (over 256), and one of them is a symlink. Name fewer files."
        return 0
      fi
    done
    joined=$(printf '%s\n' "$@")
    joined=${joined//$'\005'/}
    if sg_path_hit "$joined" path; then deny_path "$SG_HIT"; fi
    return 0
  fi
  for w in "$@"; do
    if [ "$skip" -eq 1 ]; then
      skip=0
      continue
    fi
    if is_consume_flag "$w" || is_consume_assign "$w"; then
      if is_consume_flag "$w"; then skip=1; fi
      continue
    fi
    # free-text option values (messages, titles, bodies) are prose, not paths
    case $w in
    -m | --message | --body | --title | --description | --comment | --subject | --summary | --note | --notes | --text | --msg)
      skip=1
      continue
      ;;
    --message=* | --body=* | --title=* | --description=* | --comment=* | --subject=* | --summary=* | --note=* | --notes=* | --text=* | --msg=*)
      continue
      ;;
    esac
    case $base in
    ssh | scp | sftp | autossh | mosh | sshfs)
      case $w in
      -i | -F)
        skip=1
        continue
        ;;
      esac
      ;;
    esac
    if arg_hit "$w"; then
      deny_path "$SG_HIT"
      return 0
    fi
  done
  return 0
}

# Does any word name a blocked path? (for pipeline and substitution tracking; no deny)
mentions_blocked() {
  local w
  for w in "$@"; do
    if arg_hit "$w"; then return 0; fi
  done
  return 1
}

# ---------------------------------------------------------------- recursive search sweeps

SW_INC=()
SW_EXC=()
SW_EXD=()
SW_NOHIDDEN=0
SW_MAXDEPTH=6
# "l" makes sweeps also list symlinks (their targets are checked): only for readers that follow links (xargs cat);
# ripgrep and the Grep tool do not follow them. The default "b" (block device) matches nothing in a project.
SW_LINKTYPE=b

# Would a recursive search of TARGET read a blocked file? Uses the include/exclude filters in SW_*.
sweep_hit() {
  local t=$1 f base g ok k=0
  local -a cands hits
  hits=()
  case $t in
  \~/*) if [ -n "${HOME:-}" ]; then t="$HOME/${t#\~/}"; fi ;;
  esac
  if [ "$t" != / ]; then t=${t%/}; fi
  if [ -z "$t" ]; then t=.; fi
  # a root that names a secret file or folder (secrets, .kube, ~/.aws) is a hit whether or not it exists
  if path_hit_any "$t" dir; then return 0; fi
  safe_path "$t"
  t=$SAFE_P
  if [ -f "$t" ] || [ -L "$t" ]; then
    cands=("$t")
  elif [ -d "$t" ]; then
    local IFS=$'\n'
    # Only names that can be secret files are listed (no cap here: decoys cannot push a real one out); the
    # session directory is the root, never an option: t starts with / or ./ (safe_path) or is a plain name.
    # shellcheck disable=SC2207 # newline-separated find output; globbing is off
    cands=($(find "$t" -maxdepth "$SW_MAXDEPTH" \( -name node_modules -o -name .git -o -name .venv -o -name venv -o -name __pycache__ \) -prune -o \
      \( "${FIND_EXPR[@]}" -o -type "$SW_LINKTYPE" \) -print 2>/dev/null || true))
    unset IFS
  else
    return 1
  fi
  shopt -s nocasematch
  for f in ${cands[@]+"${cands[@]}"}; do
    k=$((k + 1))
    if [ "$k" -gt 20000 ]; then break; fi
    base=${f##*/}
    ok=1
    # plain ripgrep skips hidden files and directories
    if [ "$SW_NOHIDDEN" -eq 1 ] && [[ /${f#"$t"} == */.* ]]; then continue; fi
    for g in ${SW_EXC[@]+"${SW_EXC[@]}"}; do
      # shellcheck disable=SC2053 # g is a glob from the command line
      if [[ $base == $g ]] || [[ /$f/ == */$g/* ]] || [[ $f == $g ]] || [[ ./${f#./} == $g ]]; then ok=0; fi
    done
    for g in ${SW_EXD[@]+"${SW_EXD[@]}"}; do
      if [[ /$f/ == */$g/* ]]; then ok=0; fi
    done
    if [ "$ok" -eq 1 ] && [ "${#SW_INC[@]}" -gt 0 ]; then
      ok=0
      for g in "${SW_INC[@]}"; do
        # shellcheck disable=SC2053 # g is a glob from the command line
        if [[ $base == $g ]] || [[ $f == $g ]] || [[ ./${f#./} == $g ]]; then ok=1; fi
      done
    fi
    # a type filter (Grep tool): ripgrep searches only files whose name matches the type's globs (case-insensitive
    # here, a superset), wherever they are
    if [ "$ok" -eq 1 ] && [ -n "$SW_TYPE_GLOBS" ]; then
      ok=0
      for g in $SW_TYPE_GLOBS; do
        # shellcheck disable=SC2053 # g is a ripgrep type glob
        if [[ $base == $g ]]; then ok=1; fi
      done
    fi
    if [ "$ok" -eq 1 ]; then
      shopt -u nocasematch
      if path_hit_any "$f" || link_hit "$f"; then
        if [ "$SW_COLLECT" -eq 0 ]; then return 0; fi
        # collect mode (for the deny hint): remember the path and keep going
        if [ "${#hits[@]}" -lt 512 ]; then hits[${#hits[@]}]=$f; fi
      fi
      shopt -s nocasematch
    fi
  done
  shopt -u nocasematch
  if [ "${#hits[@]}" -eq 0 ]; then return 1; fi
  if [ "$SW_COLLECT" -eq 1 ]; then
    for f in "${hits[@]}"; do
      if [ "${#SW_FOUND[@]}" -lt 64 ]; then SW_FOUND[${#SW_FOUND[@]}]=${f#"$t"/}; fi
    done
  fi
  return 0
}

SW_COLLECT=0
SW_FOUND=()
SW_TYPE_GLOBS=""

# The hint for a denied grep -r / rg sweep: the same command with an exclusion for each secret file or folder found
# under the root (ready to run, and allowed by this hook), or advice to search a narrower path when there are many.
# $1 grep|rg, $2 root, rest = the command's words. Sets SWEEP_HINT.
sweep_hint() {
  local kind=$1 root=$2 f top base w excl="" cnt=0 seen=" "
  shift 2
  SWEEP_HINT=""
  SW_COLLECT=1
  SW_FOUND=()
  sweep_hit "$root" || true
  SW_COLLECT=0
  for f in ${SW_FOUND[@]+"${SW_FOUND[@]}"}; do
    f=${f#./}
    top=${f%%/*}
    base=${f##*/}
    if [ "$top" != "$f" ] && is_secret_dir_name "$top"; then
      w=$top
      case $kind in grep) w="--exclude-dir=$(printf '%q' "$top")" ;; *) w="-g $(printf '%q' "!$top")" ;; esac
    else
      case $kind in grep) w="--exclude=$(printf '%q' "$base")" ;; *) w="-g $(printf '%q' "!$base")" ;; esac
    fi
    case $seen in *" $w "*) continue ;; esac
    seen="$seen$w "
    cnt=$((cnt + 1))
    excl="$excl $w"
  done
  if [ "$cnt" -eq 0 ] || [ "$cnt" -gt 8 ]; then return 0; fi
  SWEEP_HINT=$kind$excl
  for w in "$@"; do
    w=${w#$'\005'}
    SWEEP_HINT="$SWEEP_HINT $(printf '%q' "$w")"
  done
  return 0
}

# Is a grep/rg pattern a strict name check: ^NAME= or ^export NAME= (an anchored variable name followed by = and
# nothing else)? It can only match at the start of a line, before any value, so a count, a file list or a yes/no
# answer from it says whether a name is defined, never anything about a value. A bare NAME is not one: unanchored, it
# can match inside a value (base64 values end in letters and =), which makes a quiet search a value-guessing oracle.
# The exemption also needs every word of the search to be literal and accounted for: a word with an unresolved
# expansion ($X, $(...)) or a glob could become another -e pattern (brace lists are expanded by the tokenizer), and
# GREP_OPTIONS or RIPGREP_CONFIG_PATH, set in the command or in the environment the hook shares with the Bash tool,
# can add a pattern the hook does not see (EXEMPT_DIRTY, set by grep_parse and rg_parse; SG_NOEXEMPT).
RE_STRICT_NAME='^\^(export )?[A-Za-z_][A-Za-z0-9_]*=$'
EXEMPT_DIRTY=0
SG_NOEXEMPT=0
if [ -n "${GREP_OPTIONS:-}" ] || [ -n "${RIPGREP_CONFIG_PATH:-}" ]; then SG_NOEXEMPT=1; fi
strict_name_pat() {
  local p=$1
  if [ "$EXEMPT_DIRTY" -eq 1 ] || [ "$SG_NOEXEMPT" -eq 1 ]; then return 1; fi
  [[ $p =~ $RE_STRICT_NAME ]]
}
# Sets EXEMPT_DIRTY when any word is not plain literal text.
exempt_scan() {
  local w
  EXEMPT_DIRTY=0
  for w in "$@"; do
    case $w in
    $'\005'* | *'$'* | *'`'*)
      EXEMPT_DIRTY=1
      return 0
      ;;
    esac
  done
  return 0
}

# grep, egrep, fgrep: parse the words once. Sets GP_REC, GP_QUIET (-q -c -l -L and long forms: no matching lines are
# printed), GP_QFLAG (-q itself), GP_LISTS (-l/-L), GP_NPAT and GP_PAT (number of patterns and the last one),
# GP_PATFILE (-f), GP_ODD (an option outside the set allowed with a strict name check over a folder), GP_PODD (an
# option outside -q -s -i -E -F -G, the set allowed for a single-file name check), GP_TARGETS, and SW_INC/EXC/EXD.
grep_parse() {
  local w a c j=0 n endopt=0 havee=0
  local -a words pos
  words=("$@")
  pos=()
  GP_REC=0 GP_QUIET=0 GP_QFLAG=0 GP_LISTS=0 GP_NPAT=0 GP_PAT="" GP_PATFILE=0 GP_ODD=0 GP_PODD=0
  GP_TARGETS=()
  exempt_scan "$@"
  SW_INC=()
  SW_EXC=()
  SW_EXD=()
  n=${#words[@]}
  while [ "$j" -lt "$n" ]; do
    w=${words[j]}
    w=${w#$'\005'}
    j=$((j + 1))
    if [ "$endopt" -eq 1 ]; then
      pos[${#pos[@]}]=${words[j - 1]}
      continue
    fi
    case $w in
    --) endopt=1 ;;
    --include=*) SW_INC[${#SW_INC[@]}]=${w#*=} GP_PODD=1 ;;
    --exclude=*) SW_EXC[${#SW_EXC[@]}]=${w#*=} GP_PODD=1 ;;
    --exclude-dir=*) SW_EXD[${#SW_EXD[@]}]=${w#*=} GP_PODD=1 ;;
    --include | --exclude | --exclude-dir)
      case $w in
      --include) SW_INC[${#SW_INC[@]}]=${words[j]-} ;;
      --exclude) SW_EXC[${#SW_EXC[@]}]=${words[j]-} ;;
      *) SW_EXD[${#SW_EXD[@]}]=${words[j]-} ;;
      esac
      GP_PODD=1
      j=$((j + 1))
      ;;
    --recursive | --dereference-recursive | --directories=recurse | --dereference-recursive=*) GP_REC=1 GP_PODD=1 ;;
    --quiet | --silent) GP_QUIET=1 GP_QFLAG=1 ;;
    --count) GP_QUIET=1 GP_PODD=1 ;;
    --files-with-matches | --files-without-match) GP_QUIET=1 GP_LISTS=1 GP_PODD=1 ;;
    --regexp=*)
      havee=1
      GP_NPAT=$((GP_NPAT + 1))
      GP_PAT=${w#*=}
      ;;
    --regexp)
      havee=1
      GP_NPAT=$((GP_NPAT + 1))
      GP_PAT=${words[j]-}
      j=$((j + 1))
      ;;
    --file=* | --file)
      havee=1
      GP_PATFILE=1 GP_ODD=1 GP_PODD=1
      if [ "$w" = --file ]; then
        w=${words[j]-}
        j=$((j + 1))
      else
        w=${w#*=}
      fi
      if arg_hit "$w"; then deny_path "$SG_HIT"; fi
      ;;
    --context | --max-count | --label | --after-context | --before-context | --devices | --directories)
      if [ "${words[j]-}" = recurse ]; then GP_REC=1; fi
      GP_ODD=1 GP_PODD=1
      j=$((j + 1))
      ;;
    --ignore-case | --no-messages | --extended-regexp | --fixed-strings | --basic-regexp) ;;
    --with-filename | --no-filename | --null | --binary-files=without-match) GP_PODD=1 ;;
    --*) GP_ODD=1 GP_PODD=1 ;;
    -?*)
      a=${w#-}
      while [ -n "$a" ]; do
        c=${a:0:1}
        a=${a:1}
        case $c in
        r | R) GP_REC=1 GP_PODD=1 ;;
        q) GP_QUIET=1 GP_QFLAG=1 ;;
        c) GP_QUIET=1 GP_PODD=1 ;;
        l | L) GP_QUIET=1 GP_LISTS=1 GP_PODD=1 ;;
        s | i | E | F | G) ;;
        H | h | I | Z) GP_PODD=1 ;;
        e)
          havee=1
          GP_NPAT=$((GP_NPAT + 1))
          if [ -z "$a" ]; then
            GP_PAT=${words[j]-}
            j=$((j + 1))
          else
            GP_PAT=$a
          fi
          a=""
          ;;
        f)
          havee=1
          GP_PATFILE=1 GP_ODD=1 GP_PODD=1
          if [ -z "$a" ]; then
            if arg_hit "${words[j]-}"; then deny_path "$SG_HIT"; fi
            j=$((j + 1))
          elif arg_hit "$a"; then
            deny_path "$SG_HIT"
          fi
          a=""
          ;;
        A | B | C | m | D)
          GP_ODD=1 GP_PODD=1
          if [ -z "$a" ]; then j=$((j + 1)); fi
          a=""
          ;;
        d)
          GP_PODD=1
          if [ -z "$a" ]; then
            if [ "${words[j]-}" = recurse ]; then GP_REC=1; else GP_ODD=1; fi
            j=$((j + 1))
          elif [ "$a" = recurse ]; then
            GP_REC=1
          else
            GP_ODD=1
          fi
          a=""
          ;;
        *) GP_ODD=1 GP_PODD=1 ;;
        esac
      done
      ;;
    *) pos[${#pos[@]}]=${words[j - 1]} ;;
    esac
  done
  # with -e or -f every operand is a file; otherwise the first one is the pattern
  j=0
  if [ "$havee" -eq 0 ] && [ "${#pos[@]}" -gt 0 ]; then
    GP_NPAT=1
    GP_PAT=${pos[0]}
    j=1
  fi
  while [ "$j" -lt "${#pos[@]}" ]; do
    GP_TARGETS[${#GP_TARGETS[@]}]=${pos[j]}
    j=$((j + 1))
  done
  # grep -q '^NAME=' FILE (one strict name pattern, one file, flags among -q -s -i -E -F -G): a yes/no answer about a
  # name, allowed on any file, .env included. Its words are not data for the whole-command rule.
  GP_PROBE=0
  if [ "$GP_QFLAG" -eq 1 ] && [ "$GP_PODD" -eq 0 ] && [ "$GP_PATFILE" -eq 0 ] && [ "$GP_NPAT" -eq 1 ] &&
    [ "${#GP_TARGETS[@]}" -eq 1 ] && strict_name_pat "$GP_PAT"; then
    case ${GP_TARGETS[0]} in
    $'\005'*) ;;
    *) GP_PROBE=1 ;;
    esac
  fi
  return 0
}

# A quiet (-q), count (-c) or list (-l, -L) search reveals no line, but its answer still depends on the content: run
# over a secret file it confirms a guessed value one character at a time. So it gets the same sweep check as a
# search that prints, unless its one pattern is a strict name check (strict_name_pat).
grep_check() {
  local base=$1 w strict=0
  shift
  LIST_ROOTS=()
  case $base in
  ug | ugrep)
    # ugrep reads a configuration file (.ugrep, --config) that can add patterns: never exempt; without a file
    # operand it may search the working directory recursively
    EXEMPT_DIRTY=1
    GP_PROBE=0
    if [ "${#GP_TARGETS[@]}" -eq 0 ]; then GP_REC=1; fi
    ;;
  esac
  if [ "$GP_PROBE" -eq 1 ]; then return 0; fi
  if [ "$GP_QUIET" -eq 1 ] && [ "$GP_NPAT" -eq 1 ] && [ "$GP_PATFILE" -eq 0 ] && strict_name_pat "$GP_PAT"; then
    strict=1
  fi
  if [ "$strict" -eq 1 ] && [ "$GP_REC" -eq 1 ] && [ "$GP_ODD" -eq 0 ]; then
    # grep -rl lists the files that match: a following "| xargs cat" reads them
    if [ "$GP_LISTS" -eq 1 ]; then grep_list_roots; fi
    return 0
  fi
  for w in ${GP_TARGETS[@]+"${GP_TARGETS[@]}"}; do
    if arg_hit "$w"; then
      deny_path "$SG_HIT"
      return 0
    fi
  done
  if [ "$GP_REC" -eq 1 ]; then
    if [ "${#GP_TARGETS[@]}" -eq 0 ]; then GP_TARGETS=(.); fi
    for w in "${GP_TARGETS[@]}"; do
      resolve_root "$w"
      if sweep_hit "$ROOT_R"; then
        w=$SG_HIT
        SWEEP_HINT=""
        if [ "${#GP_TARGETS[@]}" -le 1 ]; then sweep_hint grep "$ROOT_R" "$@"; fi
        if [ -n "$SWEEP_HINT" ]; then SWEEP_HINT="$base${SWEEP_HINT#grep}"; fi
        deny_sweep "$base -r" "$w" "$SWEEP_HINT" "$GP_QUIET"
        return 0
      fi
    done
    if [ "$GP_LISTS" -eq 1 ]; then grep_list_roots; fi
  fi
  return 0
}

grep_list_roots() {
  local w
  if [ "${#GP_TARGETS[@]}" -eq 0 ]; then GP_TARGETS=(.); fi
  for w in "${GP_TARGETS[@]}"; do
    resolve_root "$w"
    LIST_ROOTS[${#LIST_ROOTS[@]}]=$ROOT_R
  done
  LIST_NOHIDDEN=0
}

# ripgrep, ag, ack: parse the words once (rg flag names; ag and ack share the common ones). Sets RP_HIDDEN
# (--hidden, -., -u, --no-ignore*: hidden files are searched too), RP_QUIET, RP_LISTS, RP_FILES (--files: no pattern), RP_NPAT,
# RP_PAT, RP_PATFILE, RP_ODD (an option outside the set allowed with a strict name check), RP_TARGETS, SW_INC/EXC.
rg_parse() {
  local w a c v j=0 n endopt=0 havee=0
  local -a words pos
  words=("$@")
  pos=()
  RP_HIDDEN=0 RP_QUIET=0 RP_LISTS=0 RP_FILES=0 RP_NPAT=0 RP_PAT="" RP_PATFILE=0 RP_ODD=0
  RP_TARGETS=()
  exempt_scan "$@"
  SW_INC=()
  SW_EXC=()
  SW_EXD=()
  n=${#words[@]}
  while [ "$j" -lt "$n" ]; do
    w=${words[j]}
    w=${w#$'\005'}
    j=$((j + 1))
    if [ "$endopt" -eq 1 ]; then
      pos[${#pos[@]}]=${words[j - 1]}
      continue
    fi
    case $w in
    --) endopt=1 ;;
    --hidden) RP_HIDDEN=1 ;;
    --no-ignore* | --unrestricted) RP_HIDDEN=1 ;;
    --regexp=*)
      havee=1
      RP_NPAT=$((RP_NPAT + 1))
      RP_PAT=${w#*=}
      ;;
    --regexp)
      havee=1
      RP_NPAT=$((RP_NPAT + 1))
      RP_PAT=${words[j]-}
      j=$((j + 1))
      ;;
    --file=* | --file)
      havee=1
      RP_PATFILE=1 RP_ODD=1
      if [ "$w" = --file ]; then
        w=${words[j]-}
        j=$((j + 1))
      else
        w=${w#*=}
      fi
      if arg_hit "$w"; then deny_path "$SG_HIT"; fi
      ;;
    --glob | --iglob)
      rg_glob "${words[j]-}"
      j=$((j + 1))
      ;;
    --glob=* | --iglob=*) rg_glob "${w#*=}" ;;
    --count | --count-matches | --quiet) RP_QUIET=1 ;;
    --files) RP_QUIET=1 RP_LISTS=1 RP_FILES=1 ;;
    --files-with-matches | --files-without-match) RP_QUIET=1 RP_LISTS=1 ;;
    --type | --type-not | --max-depth) j=$((j + 1)) ;;
    --max-count | --after-context | --before-context | --context | --threads | --max-columns | --replace | \
      --encoding | --sort | --sortr | --type-add | --ignore-file | --pre | --color | --colors | --path-separator | \
      --max-filesize | --field-match-separator | --context-separator)
      RP_ODD=1
      j=$((j + 1))
      ;;
    --ignore-case | --smart-case | --case-sensitive | --fixed-strings | --follow | --with-filename | --no-filename | \
      --no-messages | --no-require-git | --line-number) ;;
    --*) RP_ODD=1 ;;
    -?*)
      a=${w#-}
      while [ -n "$a" ]; do
        c=${a:0:1}
        a=${a:1}
        case $c in
        u) RP_HIDDEN=1 ;;
        .) RP_HIDDEN=1 ;;
        c | q) RP_QUIET=1 ;;
        l) RP_QUIET=1 RP_LISTS=1 ;;
        i | S | s | F | L | H | I | n) ;;
        e | f | g | t | T | m | A | B | C | j | M | r | E | d)
          if [ -n "$a" ]; then
            v=$a
          else
            v=${words[j]-}
            j=$((j + 1))
          fi
          a=""
          case $c in
          e)
            havee=1
            RP_NPAT=$((RP_NPAT + 1))
            RP_PAT=$v
            ;;
          f)
            havee=1
            RP_PATFILE=1 RP_ODD=1
            if arg_hit "$v"; then deny_path "$SG_HIT"; fi
            ;;
          g) rg_glob "$v" ;;
          t | T | d) ;;
          *) RP_ODD=1 ;;
          esac
          ;;
        *) RP_ODD=1 ;;
        esac
      done
      ;;
    *) pos[${#pos[@]}]=${words[j - 1]} ;;
    esac
  done
  j=0
  if [ "$havee" -eq 0 ] && [ "$RP_FILES" -eq 0 ] && [ "${#pos[@]}" -gt 0 ]; then
    RP_NPAT=1
    RP_PAT=${pos[0]}
    j=1
  fi
  while [ "$j" -lt "${#pos[@]}" ]; do
    RP_TARGETS[${#RP_TARGETS[@]}]=${pos[j]}
    j=$((j + 1))
  done
  return 0
}

rg_glob() {
  local x=${1#$'\005'}
  case $x in
  '!'*)
    x=${x#!}
    SW_EXC[${#SW_EXC[@]}]=${x%/}
    ;;
  *) SW_INC[${#SW_INC[@]}]=$x ;;
  esac
}

rg_check() {
  local base=$1 w strict=0
  shift
  rg_parse "$@"
  LIST_ROOTS=()
  if [ "$RP_FILES" -eq 1 ]; then
    # rg --files lists file names (no pattern, so no oracle): a following "| xargs cat" reads them
    rg_list_roots
    return 0
  fi
  if [ "$RP_QUIET" -eq 1 ] && [ "$RP_NPAT" -eq 1 ] && [ "$RP_PATFILE" -eq 0 ] && [ "$RP_ODD" -eq 0 ] &&
    strict_name_pat "$RP_PAT"; then
    strict=1
  fi
  for w in ${RP_TARGETS[@]+"${RP_TARGETS[@]}"}; do
    if arg_hit "$w"; then
      deny_path "$SG_HIT"
      return 0
    fi
  done
  if [ "$strict" -eq 0 ]; then
    # ripgrep skips hidden files, but not a secrets/ directory or a *.pem next to the code. Its .gitignore handling is
    # not relied on: the ignore rules can be changed from the same session (a .gitignore write, core.excludesFile, a
    # nested repository), so a git-ignored secret file still counts.
    SW_NOHIDDEN=1
    if [ "$RP_HIDDEN" -eq 1 ]; then SW_NOHIDDEN=0; fi
    if [ "${#RP_TARGETS[@]}" -eq 0 ]; then RP_TARGETS=(.); fi
    for w in "${RP_TARGETS[@]}"; do
      resolve_root "$w"
      if sweep_hit "$ROOT_R"; then
        w=$SG_HIT
        SWEEP_HINT=""
        if [ "${#RP_TARGETS[@]}" -le 1 ] && [ "$base" = rg ]; then sweep_hint rg "$ROOT_R" "$@"; fi
        SW_NOHIDDEN=0
        deny_sweep "$base" "$w" "$SWEEP_HINT" "$RP_QUIET"
        return 0
      fi
    done
    SW_NOHIDDEN=0
  fi
  if [ "$RP_LISTS" -eq 1 ]; then rg_list_roots; fi
  return 0
}

rg_list_roots() {
  local w
  if [ "${#RP_TARGETS[@]}" -eq 0 ]; then RP_TARGETS=(.); fi
  for w in "${RP_TARGETS[@]}"; do
    resolve_root "$w"
    LIST_ROOTS[${#LIST_ROOTS[@]}]=$ROOT_R
  done
  LIST_NOHIDDEN=1
  if [ "$RP_HIDDEN" -eq 1 ]; then LIST_NOHIDDEN=0; fi
}

LIST_ROOTS=()
LIST_NOHIDDEN=0
GP_PROBE=0
LIST_CONSUMER=""
FIND_ROOTS=()
FIND_NAMES=()
FIND_EXC=()
FIND_MAXDEPTH=6

# A search root as the shell would see it: $PWD / $(pwd) / other unresolved expansions and globs (* .*) mean the
# session directory, $HOME and ~ the home folder. Sets ROOT_R.
resolve_root() {
  local w=$1
  case $w in
  $'\005'*) w=. ;;
  \~ | \~/*) w=${HOME:-.}${w#\~} ;;
  '$HOME'* | '${HOME}'*) w=${HOME:-.} ;;
  *'$'*) w=. ;;
  esac
  ROOT_R=$w
}

# find: listing names is fine; -exec/-ok running a reader sweeps the roots (filtered by -name/-path).
find_check() {
  local w j=0 n x execbase="" neg=0
  local -a words execargs
  words=("$@")
  execargs=()
  FIND_ROOTS=()
  FIND_NAMES=()
  FIND_EXC=()
  FIND_MAXDEPTH=6
  n=${#words[@]}
  while [ "$j" -lt "$n" ]; do
    w=${words[j]}
    w=${w#$'\005'}
    case $w in
    -* | '(' | '!' | ')') break ;;
    esac
    resolve_root "${words[j]}"
    FIND_ROOTS[${#FIND_ROOTS[@]}]=$ROOT_R
    j=$((j + 1))
  done
  while [ "$j" -lt "$n" ]; do
    w=${words[j]}
    w=${w#$'\005'}
    j=$((j + 1))
    case $w in
    -name | -iname | -path | -ipath | -wholename | -iwholename | '!' | -not) ;;
    *) neg=0 ;;
    esac
    case $w in
    '!' | -not)
      neg=1
      continue
      ;;
    -name | -iname | -path | -ipath | -wholename | -iwholename)
      x=${words[j]-}
      x=${x#$'\005'}
      # a negated test (! -name "*.md", -not -path "./.git/*") excludes, it does not select
      if [ "$neg" -eq 1 ]; then
        FIND_EXC[${#FIND_EXC[@]}]=$x
      else
        FIND_NAMES[${#FIND_NAMES[@]}]=$x
      fi
      j=$((j + 1))
      ;;
    -maxdepth)
      x=${words[j]-}
      case $x in
      '' | *[!0-9]*) ;;
      *) if [ "$x" -lt 6 ]; then FIND_MAXDEPTH=$x; fi ;;
      esac
      j=$((j + 1))
      ;;
    -exec | -execdir | -ok | -okdir)
      neg=0
      x=${words[j]-}
      x=${x#$'\005'}
      execbase=${x##*/}
      j=$((j + 1))
      while [ "$j" -lt "$n" ]; do
        w=${words[j]}
        j=$((j + 1))
        case $w in
        ';' | '+') break ;;
        esac
        execargs[${#execargs[@]}]=$w
      done
      ;;
    esac
  done
  if [ "${#FIND_ROOTS[@]}" -eq 0 ]; then FIND_ROOTS=(.); fi
  if [ -z "$execbase" ] || is_nonreader "$execbase"; then return 0; fi
  # find -exec grep -l/-q/-c PATTERN {}: a quiet search is still an oracle on what it reads (see grep_check), so only a
  # strict name check skips the sweep
  case $execbase in
  grep | egrep | fgrep)
    grep_parse ${execargs[@]+"${execargs[@]}"}
    if [ -n "$DENY" ]; then return 0; fi
    if [ "$GP_QUIET" -eq 1 ] && [ "$GP_NPAT" -eq 1 ] && [ "$GP_PATFILE" -eq 0 ] && [ "$GP_ODD" -eq 0 ] &&
      strict_name_pat "$GP_PAT"; then
      return 0
    fi
    ;;
  rg)
    rg_parse ${execargs[@]+"${execargs[@]}"}
    if [ -n "$DENY" ]; then return 0; fi
    if [ "$RP_QUIET" -eq 1 ] && [ "$RP_NPAT" -eq 1 ] && [ "$RP_PATFILE" -eq 0 ] && [ "$RP_ODD" -eq 0 ] &&
      strict_name_pat "$RP_PAT"; then
      return 0
    fi
    ;;
  esac
  for w in ${execargs[@]+"${execargs[@]}"}; do
    if [ "$w" != "{}" ] && arg_hit "$w"; then
      deny_path "$SG_HIT"
      return 0
    fi
  done
  SW_INC=(${FIND_NAMES[@]+"${FIND_NAMES[@]}"})
  SW_EXC=(${FIND_EXC[@]+"${FIND_EXC[@]}"})
  SW_EXD=()
  for w in "${FIND_ROOTS[@]}"; do
    if sweep_hit "$w"; then
      deny_sweep "find -exec $execbase" "$SG_HIT"
      return 0
    fi
  done
  return 0
}

# git: subcommands that print or stage file contents are path-checked; the rest only touch names.
git_check() {
  local w j=0 n sub=""
  local -a words
  words=("$@")
  n=${#words[@]}
  while [ "$j" -lt "$n" ]; do
    w=${words[j]}
    w=${w#$'\005'}
    j=$((j + 1))
    case $w in
    -C | -c | --git-dir | --work-tree | --namespace) j=$((j + 1)) ;;
    -*) ;;
    *)
      sub=$w
      break
      ;;
    esac
  done
  # the message file of commit/tag/notes is read into the repository history: path-check it
  case $sub in
  commit | tag | notes)
    local k=$j
    while [ "$k" -lt "$n" ]; do
      w=${words[k]#$'\005'}
      k=$((k + 1))
      case $w in
      -F | --file)
        if arg_hit "${words[k]-}"; then
          deny_path "$SG_HIT"
          return 0
        fi
        ;;
      --file=*)
        if arg_hit "${w#--file=}"; then
          deny_path "$SG_HIT"
          return 0
        fi
        ;;
      esac
    done
    ;;
  bisect)
    # git bisect run CMD ARGS: CMD runs once per step
    if [ "${words[j]-}" = run ]; then
      shell_check "${words[*]:j+1}" 0 1
      return 0
    fi
    ;;
  submodule)
    # git submodule foreach [--recursive] CMD: CMD is a shell command run in each submodule
    local k=$j
    while [ "$k" -lt "$n" ]; do
      w=${words[k]#$'\005'}
      k=$((k + 1))
      if [ "$w" = foreach ]; then
        while [ "$k" -lt "$n" ]; do
          case ${words[k]} in
          -*) k=$((k + 1)) ;;
          *) break ;;
          esac
        done
        shell_check "${words[*]:k}" 0 1
        return 0
      fi
    done
    ;;
  esac
  # commands that read untracked files: git grep --no-index, git diff --no-index DIR, git add -f of a folder,
  # git stash show -u (untracked contents). Plain git grep (tracked files only) stays allowed.
  local all=" ${words[*]-} " rd=""
  case $sub in
  grep)
    case $all in *" --no-index "* | *" --untracked "*) rd=. ;; esac
    ;;
  diff)
    case $all in *" --no-index "*) rd="diff" ;; esac
    ;;
  add)
    case $all in
    *" -f "* | *" --force "* | *" -fA "* | *" -Af "*)
      case $all in *" -A "* | *" --all "* | *" . "* | *" -fA "* | *" -Af "* | *" :/ "*) rd=. ;; esac
      ;;
    esac
    ;;
  stash)
    case $all in *" show "*) case $all in *" -u "* | *" --include-untracked "* | *" --only-untracked "*) rd=. ;; esac ;; esac
    ;;
  esac
  if [ "$rd" = diff ]; then
    rd=""
    for w in "${words[@]:j}"; do
      w=${w#$'\005'}
      case $w in -*) continue ;; esac
      if [ -d "$w" ]; then rd=$w; fi
    done
  fi
  if [ -n "$rd" ]; then
    SW_INC=()
    SW_EXC=()
    SW_EXD=()
    if sweep_hit "$rd"; then
      deny_sweep "git $sub" "$SG_HIT"
      return 0
    fi
  fi
  case $sub in
  add | show | diff | blame | annotate | cat-file | archive | format-patch | log | whatchanged | difftool | apply | am | \
    stash | send-email | bundle | hash-object)
    while [ "$j" -lt "$n" ]; do
      w=${words[j]}
      j=$((j + 1))
      case $w in
      -m | --message | -F | --file | --grep | --author | --committer)
        j=$((j + 1))
        continue
        ;;
      --grep=* | --message=* | --author=*) continue ;;
      esac
      if arg_hit "$w"; then
        deny_path "$SG_HIT"
        return 0
      fi
    done
    ;;
  esac
  return 0
}

# tar creating an archive on stdout (tar cf - . | tar xOf -, | strings): the next command sees file contents.
tar_check() {
  local w j=0 n create=0 tostdout=1 c archive="" cdir=""
  local -a words paths
  words=("$@")
  paths=()
  n=${#words[@]}
  while [ "$j" -lt "$n" ]; do
    w=${words[j]#$'\005'}
    j=$((j + 1))
    case $w in
    --create) create=1 ;;
    --file=*)
      archive=${w#--file=}
      if [ "$archive" != - ]; then tostdout=0; fi
      ;;
    --file | -f)
      archive=${words[j]-}
      if [ "$archive" != - ]; then tostdout=0; fi
      j=$((j + 1))
      ;;
    --directory=*) cdir=${w#*=} ;;
    --directory | -C)
      cdir=${words[j]-}
      j=$((j + 1))
      ;;
    --*) ;;
    -* | [a-zA-Z]*)
      if [ "$j" -eq 1 ] || [ "${w:0:1}" = - ]; then
        c=${w#-}
        case $c in *c*) create=1 ;; esac
        case $c in
        *f)
          archive=${words[j]-}
          if [ "$archive" != - ]; then tostdout=0; fi
          j=$((j + 1))
          ;;
        esac
      else
        paths[${#paths[@]}]=$w
      fi
      ;;
    *) paths[${#paths[@]}]=$w ;;
    esac
  done
  for w in ${paths[@]+"${paths[@]}"}; do
    if arg_hit "$w"; then
      deny_path "$SG_HIT"
      return 0
    fi
  done
  # reading or extracting an archive made earlier in this command from a folder with secret files
  if [ "$create" -eq 0 ] && [ -n "$archive" ] && [ "$archive" != - ] && arg_hit "$archive"; then
    deny_path "$SG_HIT"
    return 0
  fi
  if [ "$create" -eq 1 ]; then
    SW_INC=()
    SW_EXC=()
    SW_EXD=()
    for w in ${paths[@]+"${paths[@]}"}; do
      w=${w#$'\005'}
      if [ -n "$cdir" ]; then
        case $w in /*) ;; *) w=${cdir%/}/$w ;; esac
      fi
      resolve_root "$w"
      if sweep_hit "$ROOT_R"; then
        if [ "$tostdout" -eq 1 ] && [[ $next == ?$'\037'P* ]]; then
          deny_sweep "tar to a pipe" "$SG_HIT"
          return 0
        fi
        if [ "$tostdout" -eq 0 ]; then taint_add "$archive"; fi
        break
      fi
    done
  fi
  return 0
}

# cp -R/-r/-a, mv, rsync -r/-a, ditto, zip -r: a copy or archive of a folder holding secret files taints the
# destination (see TAINT). $1 = command, rest = its words.
copy_taint() {
  local base=$1 w rec=0 dest="" j=0 n opt=1
  shift
  local -a words srcs
  words=("$@")
  srcs=()
  n=${#words[@]}
  case $base in
  mv | gmv | ditto) rec=1 ;;
  esac
  SW_INC=()
  SW_EXC=()
  SW_EXD=()
  while [ "$j" -lt "$n" ]; do
    w=${words[j]#$'\005'}
    j=$((j + 1))
    if [ "$opt" -eq 1 ]; then
      case $w in
      --) opt=0 && continue ;;
      --recursive | --archive) rec=1 && continue ;;
      --target-directory=*) dest=${w#*=} && continue ;;
      --exclude=*) SW_EXC[${#SW_EXC[@]}]=${w#*=} && continue ;;
      -t | --target-directory)
        dest=${words[j]-}
        j=$((j + 1))
        continue
        ;;
      --exclude | -e | --rsh | -x | -i | -b)
        if [ "$w" = --exclude ]; then SW_EXC[${#SW_EXC[@]}]=${words[j]-}; fi
        # zip -x/-i take patterns, rsync -e a remote shell
        case $base/$w in
        zip/-x | zip/-i | rsync/-e | rsync/--rsh | */--exclude) j=$((j + 1)) ;;
        esac
        continue
        ;;
      --*) continue ;;
      -*)
        case $w in *[rRa]*) rec=1 ;; esac
        continue
        ;;
      esac
    fi
    srcs[${#srcs[@]}]=${words[j - 1]}
  done
  case $base in
  zip)
    # zip [-r] ARCHIVE PATHS...
    if [ "${#srcs[@]}" -lt 2 ]; then return 0; fi
    dest=${srcs[0]}
    srcs=("${srcs[@]:1}")
    ;;
  *)
    if [ -z "$dest" ]; then
      if [ "${#srcs[@]}" -lt 2 ]; then return 0; fi
      dest=${srcs[${#srcs[@]} - 1]}
      unset "srcs[${#srcs[@]}-1]"
    fi
    ;;
  esac
  if [ "$rec" -eq 0 ]; then return 0; fi
  for w in ${srcs[@]+"${srcs[@]}"}; do
    case $w in *:*) continue ;; esac
    resolve_root "$w"
    if sweep_hit "$ROOT_R"; then
      case $dest in *:*) ;; *) taint_add "$dest" ;; esac
      return 0
    fi
  done
  return 0
}

# declare / typeset / readonly: -p, or flags with no names, print variables with their values.
declare_check() {
  local base=$1 w flags="" names=0
  shift
  for w in "$@"; do
    case $w in
    -* | +*) flags="$flags${w#?}" ;;
    *) names=$((names + 1)) ;;
    esac
  done
  case $flags in
  *p*)
    deny_dump "$base -p"
    return 0
    ;;
  esac
  if [ "$names" -eq 0 ]; then
    case $flags in
    *f* | *F*) ;;
    *) deny_dump "$base${flags:+ -$flags}" ;;
    esac
  fi
  return 0
}

# ---------------------------------------------------------------- the conservative whole-command rule
# Shell constructs can move a secret name into place in many ways (loops, functions, arrays, set --, variables used
# as commands). Instead of modelling each, the whole command is judged at once:
#   1. a blocked name appears anywhere as data (an argument, an assignment value, a loop list, a here-string, the
#      input of a read loop) and the command also runs a reader, an interpreter, a shell, xargs, or a command taken
#      from a variable -> deny;
#   2. a command taken from a variable ($c, "$@", "${c[@]}") and env/printenv appear as data -> deny;
#   3. a reader argument the tokenizer could not resolve (.$x, ".$1") becomes a blocked name when one of the data
#      words is put in place of its expansion -> deny.
# Prose (commit messages, --body/--title values) and values the program consumes (--env-file) are not data.

is_reader() {
  case $1 in
  cat | tac | nl | head | tail | less | more | most | bat | batcat | view | vi | vim | nvim | nano | emacs | ed | sed | \
    gsed | awk | gawk | mawk | nawk | cut | sort | uniq | strings | od | xxd | hexdump | base64 | base32 | grep | egrep | \
    fgrep | zgrep | ug | ugrep | rg | ag | ack | jq | yq | tee | dd | openssl | gpg | diff | cmp | comm | paste | join | fold | fmt | \
    pr | iconv | curl | wget | nc | ncat | socat | scp | rsync | sftp | tar | zip | gzip | bzip2 | xz | zstd | 7z | \
    source | . | eval | xargs | rev | wc | md5 | md5sum | sha1sum | sha256sum | shasum | get-content | gc | \
    select-string | sls) return 0 ;;
  esac
  return 1
}

data_word() {
  local w=${1#$'\005'}
  if [ "$cl_ndata" -ge 256 ]; then return 0; fi
  # very long words are code or prose; the per-command checks still see them
  if [ "${#w}" -gt 1024 ]; then return 0; fi
  # a bare name.env that is not a file (process.env in a search or a message) is not a secret file name
  case $w in
  */* | .* | *[[:space:]]*) ;;
  *.env) if [ ! -e "$w" ]; then return 0; fi ;;
  esac
  cl_ndata=$((cl_ndata + 1))
  cl_data[${#cl_data[@]}]=$w
  case $w in
  env | printenv | env.exe) cl_dump=1 ;;
  esac
  if [ -z "$cl_blk" ] && arg_hit "$1" dir; then cl_blk=$SG_HIT; fi
  return 0
}

# Whitespace-separated words of a text (here-strings, heredoc bodies of read loops).
data_words() {
  local t w
  local -a ws
  t=$(printf '%s' "$1" | tr '\036\t\n' '   ')
  # shellcheck disable=SC2206 # split on spaces; globbing is off
  ws=($t)
  for w in ${ws[@]+"${ws[@]}"}; do data_word "$w"; done
  return 0
}

# Data words of a simple command, skipping prose option values, consumed values and exclusion globs.
COLLECT_SKIP_OPERAND=0
collect_data() {
  local w skip=0 took=0 prose=0
  for w in "$@"; do
    if [ "$cl_ndata" -ge 256 ]; then break; fi
    # long words are code or prose (checked by the per-command rules); pattern matching on them is slow in bash 3.2
    if [ "${#w}" -gt 1024 ]; then
      skip=0
      prose=0
      continue
    fi
    if [ "$skip" -eq 1 ]; then
      if [ "$prose" -eq 1 ] && [ "${#cl_prose[@]}" -lt 16 ]; then cl_prose[${#cl_prose[@]}]=${w#$'\005'}; fi
      skip=0
      prose=0
      continue
    fi
    if [ "$COLLECT_SKIP_OPERAND" -eq 1 ] && [ "$took" -eq 0 ]; then
      case ${w#$'\005'} in
      -e | --regexp | -f | --file) took=1 ;;
      -*) ;;
      *)
        took=1
        continue
        ;;
      esac
    fi
    case ${w#$'\005'} in
    -m | --message | --body | --title | --description | --comment | --subject | --summary | --note | --notes | --text | \
      --msg)
      # prose is not data, but it is kept: a name in it that comes back out to xargs is checked (command_rule)
      skip=1
      prose=1
      continue
      ;;
    --grep | --exclude | --exclude-dir | -F | -out | -keyout)
      skip=1
      continue
      ;;
    --message=* | --body=* | --title=* | --description=* | --comment=* | --subject=* | --summary=* | --note=* | \
      --notes=* | --text=* | --msg=*)
      if [ "${#cl_prose[@]}" -lt 16 ]; then cl_prose[${#cl_prose[@]}]=${w#*=}; fi
      continue
      ;;
    --grep=* | --exclude=* | --exclude-dir=* | '!'*) continue ;;
    -g | --glob | --iglob)
      skip=1
      continue
      ;;
    esac
    if is_consume_flag "${w#$'\005'}"; then
      skip=1
      continue
    fi
    if is_consume_assign "${w#$'\005'}"; then continue; fi
    data_word "$w"
  done
  return 0
}

command_rule() {
  local u dw m cand re='\$\{[^}]*\}|\$\(\)|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*]'
  # xtrace prints every traced command with its variables expanded (to stderr, which Claude sees); SHELLOPTS=xtrace
  # passed through env or export turns it on for a child shell
  if [ -z "$cl_xtrace" ]; then
    shopt -s nocasematch
    if [[ $cmd =~ (SHELLOPTS|BASHOPTS)=[^[:space:]]*x_?trace ]]; then cl_xtrace="SHELLOPTS=xtrace"; fi
    shopt -u nocasematch
  fi
  if [ -n "$cl_xtrace" ] && var_hit "$cmd"; then
    deny_other "\"$cl_xtrace\" traces each command with its variables expanded, so the value of $VAR_HIT would be printed. Leave tracing off for commands that use a secret, or trace only the commands that do not."
    return 0
  fi
  if [ -n "$cl_blk" ] && { [ "$cl_reader" -eq 1 ] || [ "$cl_expcmd" -eq 1 ]; }; then
    deny_other "a secret file name ($cl_blk) appears in a command that also reads files or runs a command taken from a variable. secret-guard does not try to follow names through variables, loops or functions; name only the files you need, and not secret ones."
    return 0
  fi
  if [ "$cl_expcmd" -eq 1 ] && [ "$cl_dump" -eq 1 ]; then
    deny_dump "a command taken from a variable"
    return 0
  fi
  # while read f; do cat "$f"; done < list.txt: names read from a file by a loop that also runs a reader
  if [ "$cl_read" -eq 1 ] && [ "$cl_reader" -eq 1 ]; then
    for u in ${cl_infiles[@]+"${cl_infiles[@]}"}; do
      if list_file_hit "$u"; then
        deny_other "a read loop takes file names from ${u#$'\005'}, which include $SG_HIT, and the same command reads files. Name the files you need directly."
        return 0
      fi
    done
  fi
  # a name passed through prose (git commit -m .env) and read back out to xargs, a shell or a read loop
  if [ "$cl_pipenames" -eq 1 ]; then
    for u in ${cl_prose[@]+"${cl_prose[@]}"}; do
      if names_hit "$u"; then
        deny_other "a secret file name ($SG_HIT) in a commit message or other prose also reaches xargs, a shell or a reader in the same command. Name the files you need directly."
        return 0
      fi
    done
  fi
  for u in ${cl_unres[@]+"${cl_unres[@]}"}; do
    if ! [[ $u =~ $re ]]; then continue; fi
    m=${BASH_REMATCH[0]}
    for dw in ${cl_data[@]+"${cl_data[@]}"}; do
      cand=${u/"$m"/$dw}
      if path_hit_any "$cand"; then
        deny_other "\"$u\" can become $SG_HIT with a value used elsewhere in the command. Name the files you need directly."
        return 0
      fi
    done
  done
  return 0
}

# Sets LIST_CONSUMER (the command, for the reason) and xargs_file (a list file) when the command at args[i] reads
# file names from its input or from a list file: cpio -o/-p (stdin), tar -T/--files-from, zip -@ (stdin), rsync
# --files-from. A list read from "-" is stdin, so the pipe checks for xargs apply.
list_consumer_check() {
  local c=${args[i]-} w k
  c=${c#$'\005'}
  c=${c##*/}
  case $c in
  cpio)
    for w in "${args[@]:i+1}"; do
      case $w in
      --create | --pass-through | -*o* | -*p*)
        case $w in --*[!a-z-]* | --[!cp]*) ;; *) LIST_CONSUMER="cpio" ;; esac
        ;;
      esac
    done
    ;;
  tar | gtar | bsdtar)
    k=$((i + 1))
    while [ "$k" -lt "$n" ]; do
      w=${args[k]#$'\005'}
      k=$((k + 1))
      case $w in
      -T | --files-from) LIST_CONSUMER="$c -T" && xargs_file=${args[k]-} && k=$((k + 1)) ;;
      --files-from=*) LIST_CONSUMER="$c -T" && xargs_file=${w#*=} ;;
      -[!-]*T*)
        LIST_CONSUMER="$c -T"
        case $w in
        *T) xargs_file=${args[k]-} && k=$((k + 1)) ;;
        *) xargs_file=${w#*T} ;;
        esac
        ;;
      esac
    done
    ;;
  zip)
    for w in "${args[@]:i+1}"; do
      case $w in -@ | --names-stdin | -[!-]*@*) LIST_CONSUMER="zip -@" ;; esac
    done
    ;;
  rsync)
    k=$((i + 1))
    while [ "$k" -lt "$n" ]; do
      w=${args[k]#$'\005'}
      k=$((k + 1))
      case $w in
      --files-from=*) LIST_CONSUMER="rsync --files-from" && xargs_file=${w#*=} ;;
      --files-from) LIST_CONSUMER="rsync --files-from" && xargs_file=${args[k]-} && k=$((k + 1)) ;;
      esac
    done
    ;;
  esac
  if [ "$xargs_file" = - ]; then xargs_file=""; fi
  return 0
}

# set -x, set -o xtrace, bash -x, sh -xc ...: remember it (cl_xtrace in shell_check) for command_rule, which denies
# when the same command also expands a secret-named variable. set +x turns tracing off and is not counted.
xtrace_check() {
  local base=$1 w o=0 flags=""
  shift
  case $base in
  set | sh | bash | zsh | dash | ksh | mksh | setopt | typeset | declare | functions) ;;
  *) return 0 ;;
  esac
  for w in "$@"; do
    w=${w#$'\005'}
    case $base in
    setopt)
      # zsh option names ignore case and underscores: setopt xtrace, setopt XTRACE, setopt x_trace
      if xtrace_name "$w"; then cl_xtrace="setopt $w"; fi
      continue
      ;;
    typeset | declare | functions)
      # typeset -ft f / functions -t f: trace a function (ksh, zsh)
      case $w in -*) flags=$flags${w#-} ;; esac
      continue
      ;;
    esac
    if [ "$o" -eq 1 ]; then
      if xtrace_name "$w"; then cl_xtrace="$base -o $w"; fi
      o=0
      continue
    fi
    case $w in
    --) break ;;
    --*) ;;
    -o) o=1 ;;
    -*x*) cl_xtrace="$base $w" ;;
    -* | +*) ;;
    *) break ;;
    esac
  done
  case $base in
  typeset | declare | functions)
    case $flags in *t*) if [ "$base" = functions ] || [[ $flags == *f* ]]; then cl_xtrace="$base -$flags"; fi ;; esac
    ;;
  esac
  return 0
}

xtrace_name() {
  local x=$1
  x=${x//_/}
  shopt -s nocasematch
  case $x in
  xtrace)
    shopt -u nocasematch
    return 0
    ;;
  esac
  shopt -u nocasematch
  return 1
}

# True when every argument is an option (bash -s, python3 -, node): the program reads its code from stdin.
only_options() {
  local w
  for w in "$@"; do
    case $w in
    -*) ;;
    *) return 1 ;;
    esac
  done
  return 0
}

# Does any whitespace-separated word of TEXT name a blocked file? (names fed to xargs on stdin)
names_hit() {
  local t w
  local -a ws
  # split on spaces, tabs, newlines and encoded newlines (no ${//}: it is quadratic in bash 3.2 on long text)
  t=$(printf '%s' "$1" | tr '\036\t\n' '   ')
  # shellcheck disable=SC2206 # split on spaces; globbing is off
  ws=($t)
  for w in ${ws[@]+"${ws[@]}"}; do
    if arg_hit "$w"; then return 0; fi
  done
  return 1
}

# A list of file names (one per line): each checked like a word (symlinks included) when there are up to 100, else
# one linear match of the whole text (newlines are boundaries for every pattern).
list_hit() {
  local t=$1 nl
  nl=${t//[!$'\n']/}
  if [ "${#nl}" -le 100 ]; then
    names_hit "$t"
    return $?
  fi
  sg_path_hit "$t" path
}

# xargs reading names from a file: a regular file inside the session folder, at most 64 KB, is read and its names
# checked. A larger file, or one elsewhere, is not read (a documented limit).
list_file_hit() {
  local f=${1#$'\005'} size t
  case $f in '' | *'$'* | *'`'*) return 1 ;; esac
  norm_path "$f"
  if [ -z "$NORM_REL" ] || [ "$NORM_REL" = . ] || [ ! -f "$NORM_ABS" ] || [ -L "$NORM_ABS" ] || [ ! -r "$NORM_ABS" ]; then
    return 1
  fi
  size=$(wc -c <"$NORM_ABS" 2>/dev/null | tr -d '[:space:]') || return 1
  case $size in '' | *[!0-9]*) return 1 ;; esac
  if [ "$size" -gt 65536 ]; then return 1; fi
  t=$(cat -- "$NORM_ABS" 2>/dev/null) || return 1
  list_hit "$t"
}

# git ls-files [PATHSPEC...] piped to a reader: run git ls-files once (only then) in the command's folder and check
# the names it prints, plus the targets of tracked symlinks. git runs with the repository's fsmonitor and hooks
# turned off and the caller's GIT_* variables removed. Without git, or outside a repository, there is nothing to
# read and nothing is denied.
gitls_hit() {
  local out links l
  if ! command -v git >/dev/null 2>&1; then return 1; fi
  out=$(env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_CONFIG_PARAMETERS -u GIT_CONFIG_COUNT \
    git -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.quotePath=false -C "$CMD_BASE" \
    ls-files -s -- "$@" 2>/dev/null) || return 1
  if [ -z "$out" ]; then return 1; fi
  # "mode object stage<TAB>path": the names, and the paths of tracked symlinks (mode 120000)
  links=$(printf '%s\n' "$out" | awk -F '\t' '$1 ~ /^120000 / { print $2 }')
  out=$(printf '%s\n' "$out" | cut -f2-)
  if list_hit "$out"; then return 0; fi
  if [ -n "$links" ]; then
    local IFS=$'\n'
    for l in $links; do
      unset IFS
      if link_hit "$CMD_BASE/$l"; then return 0; fi
    done
    unset IFS
  fi
  return 1
}

# Secret-injecting launchers (op run, doppler run, aws-vault exec, dotenv run, direnv exec, ...) are transparent:
# find the command they start. Uses args/n/depth of segment(). Sets LAUNCH_NEXT to the index of that command, or -1
# when there is none or it was a shell string checked here. Returns 1 when the word is not used as a launcher.
launcher_skip() {
  local name=$1 k=$2 sub j dd=-1 x
  sub=${args[k + 1]-}
  LAUNCH_NEXT=-1
  case $name in
  op | doppler | infisical | teller) if [ "$sub" != run ]; then return 1; fi ;;
  aws-vault | chamber | direnv | berglas | ksm) if [ "$sub" != exec ]; then return 1; fi ;;
  railway | bws) if [ "$sub" != run ]; then return 1; fi ;;
  sops) if [ "$sub" != exec-env ] && [ "$sub" != exec-file ]; then return 1; fi ;;
  dotenv | dotenvx | dotenv-cli)
    case " ${args[*]:k+1} " in
    *" run "* | *" -- "*) ;;
    *) return 1 ;;
    esac
    ;;
  esac
  j=$((k + 1))
  while [ "$j" -lt "$n" ]; do
    x=${args[j]#$'\005'}
    case $x in
    --)
      dd=$j
      break
      ;;
    --command=*)
      shell_check "${x#--command=}" "$PS_MODE" $((depth + 1))
      return 0
      ;;
    --command)
      shell_check "${args[j + 1]-}" "$PS_MODE" $((depth + 1))
      return 0
      ;;
    esac
    j=$((j + 1))
  done
  if [ "$dd" -ge 0 ]; then
    j=$((dd + 1))
  else
    case $name in
    direnv) j=$((k + 3)) ;;
    sops)
      shell_check "${args[k + 3]-}" "$PS_MODE" $((depth + 1))
      return 0
      ;;
    aws-vault | chamber)
      j=$((k + 2))
      while [ "$j" -lt "$n" ] && [[ ${args[j]} == -* ]]; do j=$((j + 1)); done
      j=$((j + 1))
      ;;
    dotenv | dotenvx | dotenv-cli)
      j=$((k + 1))
      while [ "$j" -lt "$n" ]; do
        case ${args[j]} in
        -f | -e | -c | -v | --file | --env-file | -fk | --format) j=$((j + 2)) ;;
        -* | run) j=$((j + 1)) ;;
        *) break ;;
        esac
      done
      ;;
    summon)
      j=$((k + 1))
      while [ "$j" -lt "$n" ]; do
        case ${args[j]} in
        -p | --provider | -f | -D | -e | --environment) j=$((j + 2)) ;;
        -*) j=$((j + 1)) ;;
        *) break ;;
        esac
      done
      ;;
    *)
      j=$((k + 1))
      case $name in
      op | doppler | infisical | teller | berglas | ksm | railway | bws) j=$((k + 2)) ;;
      esac
      while [ "$j" -lt "$n" ] && [[ ${args[j]} == -* ]]; do j=$((j + 1)); done
      ;;
    esac
    # without "--", flag values cannot be told from the command: check every suffix too
    launcher_suffix_scan $((k + 1))
    if [ -n "$DENY" ]; then return 0; fi
  fi
  if [ "$j" -lt "$n" ]; then LAUNCH_NEXT=$j; fi
  return 0
}

# ls / fd: remember what a following "| xargs <reader>" would receive (pipe_* locals of shell_check).
lister_roots() {
  local name=$1 w hidden=0 rec=0 took=0 fdexec=0 fdcmd="" endopt=0
  shift
  pipe_roots=()
  pipe_names=()
  for w in "$@"; do
    w=${w#$'\005'}
    if [ "$endopt" -eq 1 ]; then
      if [ "$name" != fd ] && [ "$name" != fdfind ] || [ "$took" -eq 1 ]; then
        pipe_roots[${#pipe_roots[@]}]=$w
      else
        took=1
      fi
      continue
    fi
    if [ "$w" = -- ]; then
      endopt=1
      continue
    fi
    case $name in
    fd | fdfind)
      case $w in
      -x | --exec | -X | --exec-batch)
        fdexec=1
        continue
        ;;
      esac
      if [ "$fdexec" -eq 1 ]; then
        if [ -z "$fdcmd" ]; then fdcmd=${w##*/}; fi
        continue
      fi
      case $w in
      -H | --hidden | -u | --unrestricted | -uu) hidden=1 ;;
      -*) ;;
      *)
        if [ "$took" -eq 0 ]; then
          took=1
        else
          pipe_roots[${#pipe_roots[@]}]=$w
        fi
        ;;
      esac
      rec=1
      ;;
    *)
      case $w in
      --all | --almost-all) hidden=1 ;;
      --recursive) rec=1 ;;
      --*) ;;
      -*)
        case $w in *[aA]*) hidden=1 ;; esac
        case $w in *R*) rec=1 ;; esac
        ;;
      *) pipe_roots[${#pipe_roots[@]}]=$w ;;
      esac
      ;;
    esac
  done
  if [ "${#pipe_roots[@]}" -eq 0 ]; then pipe_roots=(.); fi
  pipe_nohidden=1
  if [ "$hidden" -eq 1 ]; then pipe_nohidden=0; fi
  pipe_depth=1
  if [ "$rec" -eq 1 ]; then pipe_depth=6; fi
  # fd -x cat / fd -X cat runs a reader on every file it finds
  if [ -n "$fdcmd" ] && ! is_nonreader "$fdcmd" && ! is_echo "$fdcmd"; then
    SW_INC=()
    SW_EXC=()
    SW_EXD=()
    SW_NOHIDDEN=$pipe_nohidden
    for w in "${pipe_roots[@]}"; do
      if sweep_hit "$w"; then
        SW_NOHIDDEN=0
        deny_xargs "$SG_HIT" "$fdcmd (fd -x)"
        return 0
      fi
    done
    SW_NOHIDDEN=0
  fi
  return 0
}

# A launcher whose own flags take values (envconsul -prefix x env) hides where its command starts. Check every
# suffix of its arguments as if it were the command: deny when one is an environment dump or a secret printer.
launcher_suffix_scan() {
  local p=$1 q x norm
  while [ "$p" -lt "$n" ]; do
    x=${args[p]#$'\005'}
    x=${x##*/}
    norm=$x
    q=$((p + 1))
    while [ "$q" -lt "$n" ]; do
      norm="$norm ${args[q]#$'\005'}"
      q=$((q + 1))
    done
    shopt -s nocasematch
    if sg_cmd_match DUMP "$norm" || { shopt -s nocasematch && [[ $norm =~ ^env(\ +(-[A-Za-z0-9-]+|[A-Za-z_][A-Za-z0-9_]*=[^\ ]*))*$ ]]; }; then
      shopt -u nocasematch
      deny_dump "$x"
      return 0
    fi
    if sg_cmd_match PRINTER "$norm"; then
      shopt -u nocasematch
      deny_printer "$x"
      return 0
    fi
    shopt -u nocasematch
    p=$((p + 1))
  done
  return 0
}

# "pass NAME", "pass show NAME" and "pass grep" print secrets; pass ls/insert/generate/... do not.
pass_prints() {
  local a
  if [ "$1" != pass ]; then return 1; fi
  shift
  for a in "$@"; do
    case $a in
    -*) continue ;;
    ls | list | insert | add | generate | edit | rm | remove | delete | mv | rename | cp | copy | init | git | find | \
      search | help | version) return 1 ;;
    *) return 0 ;;
    esac
  done
  return 1
}

# Is the command in the next (piped) record a consumer that does not display its input? (docker login, wc, ...)
pipe_consumer() {
  local rec=$1 w k=2
  local -a nf
  local IFS=$'\037'
  # shellcheck disable=SC2206 # split the record on the unit separator; globbing is off
  nf=($rec)
  unset IFS
  while [ "$k" -lt "${#nf[@]}" ]; do
    w=${nf[k]#$'\005'}
    case $w in
    [A-Za-z_]*=* | $'\002'* | $'\003'* | $'\004'* | $'\006'*) k=$((k + 1)) ;;
    *) break ;;
    esac
  done
  w=${nf[k]-}
  w=${w#$'\005'}
  w=${w##*/}
  if [ -z "$w" ] || is_display "$w" || is_shell "$w" || is_interp "$w"; then return 1; fi
  case $w in
  jq | yq | tr | sed | gsed | awk | gawk | cut | grep | egrep | rg | sort | uniq | fold | column | xargs | paste | \
    nl | pr | fmt | expand | iconv | dd | openssl | gpg | xclip | ssh) return 1 ;;
  esac
  return 0
}

# ---------------------------------------------------------------- shell commands

PS_MODE=0

shell_check() {
  local cmd=$1 ps=$2 depth=$3 out line k nseg
  local -a lines
  if [ "$depth" -gt 4 ]; then
    deny_other "the command nests shells too deeply to check."
    return 0
  fi
  local saved_ps=$PS_MODE
  PS_MODE=$ps
  out=$(printf '%s' "$cmd" | LC_ALL=C awk -v ps="$ps" -f "$SG_LIB/tokenize.awk") || {
    deny_other "the command could not be parsed."
    PS_MODE=$saved_ps
    return 0
  }
  local IFS=$'\n'
  # shellcheck disable=SC2206 # one tokenizer record per line; globbing is off
  lines=($out)
  unset IFS
  case $'\n'"$out"$'\n' in
  *$'\nX\n'*)
    deny_other "the command is too complex to check (it exceeds secret-guard's analysis budget: very large expanded values, too many words, segments or nested substitutions). Split it into simpler commands, or put the logic in a script file."
    PS_MODE=$saved_ps
    return 0
    ;;
  esac
  nseg=${#lines[@]}
  # pipeline and substitution state
  local pipe_hit=0 pipe_echo="" pipe_decoder=0 subst_hit=0 subst_printer=0 pipe_name="" pipe_nohidden=0 pipe_depth=6
  local loop_var="" loop_name="" loop_nohidden=0 loop_depth=6 subst_echo="" subst_nohidden=0 subst_depth=6 pipe_prn=0
  local pipe_gitls=0 subst_gitls=0 cl_pipenames=0 cl_read=0
  local cl_blk="" cl_dump=0 cl_reader=0 cl_expcmd=0 cl_ndata=0 cl_xtrace=""
  local -a cl_unres cl_data cl_prose pipe_gitls_paths subst_gitls_paths pipe_lists subst_lists cl_infiles
  pipe_lists=()
  subst_lists=()
  cl_infiles=()
  cl_unres=()
  cl_data=()
  cl_prose=()
  pipe_gitls_paths=()
  subst_gitls_paths=()
  local -a loop_roots loop_names subst_roots subst_names
  loop_roots=()
  loop_names=()
  subst_roots=()
  subst_names=()
  local -a pipe_roots pipe_names
  pipe_roots=()
  pipe_names=()
  k=0
  while [ "$k" -lt "$nseg" ] && [ -z "$DENY" ]; do
    line=${lines[k]}
    k=$((k + 1))
    segment "$line" "$depth" "${lines[k]-}"
  done
  if [ -z "$DENY" ]; then command_rule; fi
  PS_MODE=$saved_ps
  return 0
}

# Analyse one tokenizer record. Uses (and updates) the pipeline state locals of shell_check.
segment() {
  local line=$1 depth=$2 next=$3 ty sep w i n base cmdword c body x
  LIST_CONSUMER=""
  local -a f args rest
  local IFS=$'\037'
  # shellcheck disable=SC2206 # split the record on the unit separator; globbing is off
  f=($line)
  unset IFS
  ty=${f[0]}
  sep=${f[1]-N}

  if [ "$ty" = B ]; then
    body=${f[4]-}
    # an unquoted heredoc expands $VARS: a secret-named one would land in the command's input or output
    if [ "${f[3]-1}" = 0 ] && var_hit "$body"; then
      deny_var "heredoc" "$VAR_HIT"
      return 0
    fi
    case " ${f[2]-} " in
    *" while "* | *" until "* | *" read "* | *" done "* | *" xargs "* | *" for "* | *" select "*) data_words "$body" ;;
    esac
    for c in ${f[2]-}; do
      c=${c#$'\005'}
      c=${c##*/}
      shopt -s nocasematch
      if is_shell "$c"; then
        shopt -u nocasematch
        shell_check "$(printf '%s' "$body" | tr '\036' '\n')" 0 $((depth + 1))
        return 0
      fi
      if is_interp "$c"; then
        shopt -u nocasematch
        code_check "$body" "$c"
        return 0
      fi
      shopt -u nocasematch
      if [ "$c" = xargs ] && names_hit "$body"; then
        deny_xargs "$SG_HIT" ""
        return 0
      fi
    done
    return 0
  fi

  if [ "$sep" = N ]; then
    pipe_prn=0
    pipe_gitls=0
    pipe_gitls_paths=()
    pipe_lists=()
    pipe_hit=0
    pipe_echo=""
    pipe_decoder=0
    pipe_roots=()
    pipe_names=()
    pipe_name=""
    pipe_nohidden=0
    pipe_depth=6
  fi

  # redirections and here-strings
  args=()
  local -a hstrings
  hstrings=()
  local stdout_null=0 stdout_file=0 stdin_file="" xargs_file=""
  n=${#f[@]}
  i=2
  while [ "$i" -lt "$n" ]; do
    w=${f[i]}
    i=$((i + 1))
    case $w in
    $'\002'*)
      if arg_hit "${w#?}"; then
        deny_path "$SG_HIT"
        return 0
      fi
      stdin_file=${w#?}
      if [ "${#cl_infiles[@]}" -lt 8 ]; then cl_infiles[${#cl_infiles[@]}]=$stdin_file; fi
      ;;
    $'\003'* | $'\006'*)
      x=${w#?}
      x=${x#$'\005'}
      if [ "${w:0:1}" = $'\003' ]; then
        stdout_file=1
        case $x in
        /dev/null | NUL | '$null') stdout_null=1 ;;
        esac
      fi
      if arg_hit "${w#?}"; then
        deny_write "$SG_HIT"
        return 0
      fi
      shopt -s nocasematch
      if [[ $x =~ $RE_SETTINGS ]]; then ask_settings "$x"; fi
      shopt -u nocasematch
      ;;
    $'\004'*)
      if var_hit "${w#?}"; then
        deny_var "here-string" "$VAR_HIT"
        return 0
      fi
      hstrings[${#hstrings[@]}]=${w#?}
      data_words "${w#?}"
      ;;
    *) args[${#args[@]}]=$w ;;
    esac
  done
  n=${#args[@]}

  # leading assignments, keywords and wrappers
  i=0
  local xargs=0 j
  shopt -s nocasematch
  while [ "$i" -lt "$n" ]; do
    w=${args[i]#$'\005'}
    case $w in
    [A-Za-z_]*=*) ;;
    */*) w=${w##*/} ;;
    esac
    case $w in
    [A-Za-z_]*=*)
      x=${w%%=*}
      x=${x%+}
      x=${x%%\[*}
      case $x in
      *[!A-Za-z0-9_]*) break ;;
      esac
      case $x=${w#*=} in
      SHELLOPTS=*xtrace* | BASHOPTS=*xtrace*) cl_xtrace="$x=xtrace" ;;
      esac
      data_word "${w#*=}"
      i=$((i + 1))
      ;;
    '!' | '{' | '}' | 'then' | 'do' | 'else' | 'elif' | 'if' | 'while' | 'until' | 'time' | 'fi' | 'done' | 'esac' | noglob | coproc) i=$((i + 1)) ;;
    'for' | 'select')
      # for NAME in WORDS: the loop body reads NAME, so a secret file in WORDS is remembered for it
      shopt -u nocasematch
      x=${args[i + 1]-}
      if [ "${args[i + 2]-}" = in ]; then
        j=$((i + 3))
        while [ "$j" -lt "$n" ]; do
          data_word "${args[j]}"
          if [ -z "$loop_name" ] && arg_hit "${args[j]}"; then
            loop_var=$x
            loop_name=$SG_HIT
            loop_roots=()
          fi
          case ${args[j]} in
          *'$()'*)
            if [ -z "$loop_name" ] && [ "${#subst_roots[@]}" -gt 0 ]; then
              loop_var=$x
              loop_roots=("${subst_roots[@]}")
              loop_names=(${subst_names[@]+"${subst_names[@]}"})
              loop_nohidden=$subst_nohidden
              loop_depth=$subst_depth
            fi
            ;;
          esac
          j=$((j + 1))
        done
      fi
      return 0
      ;;
    'function')
      # function NAME { body }: drop the header, keep checking the body
      i=$((i + 2))
      ;;
    sudo | doas)
      i=$((i + 1))
      while [ "$i" -lt "$n" ]; do
        case ${args[i]} in
        -u | -g | -C | -h | -p | -U | -r | -t) i=$((i + 2)) ;;
        -*) i=$((i + 1)) ;;
        *) break ;;
        esac
      done
      ;;
    busybox | toybox)
      i=$((i + 1))
      ;;
    npx | pnpx | bunx)
      i=$((i + 1))
      while [ "$i" -lt "$n" ]; do
        case ${args[i]} in
        -c | --call)
          shopt -u nocasematch
          shell_check "${args[i + 1]-}" 0 $((depth + 1))
          if [ -n "$DENY" ]; then return 0; fi
          shopt -s nocasematch
          i=$((i + 2))
          ;;
        -p | --package) i=$((i + 2)) ;;
        -*) i=$((i + 1)) ;;
        *) break ;;
        esac
      done
      ;;
    command | builtin)
      i=$((i + 1))
      # command -p CMD runs CMD with a default PATH; -v/-V only describe it
      while [ "$i" -lt "$n" ]; do
        case ${args[i]} in
        -v | -V | -pv | -pV | -vp | -Vp)
          shopt -u nocasematch
          return 0
          ;;
        -p | --) i=$((i + 1)) ;;
        *) break ;;
        esac
      done
      ;;
    exec | nohup | stdbuf | caffeinate | unbuffer | chronic | ionice | nice | timeout | gtimeout | arch | script)
      # skip the wrapper's own options; those listed per wrapper take a value
      x=$w
      i=$((i + 1))
      while [ "$i" -lt "$n" ]; do
        case $x/${args[i]} in
        */--) i=$((i + 1)) && break ;;
        exec/-a | stdbuf/-i | stdbuf/-o | stdbuf/-e | caffeinate/-t | caffeinate/-w | ionice/-c | ionice/-n | \
          ionice/-p | nice/-n | timeout/-s | timeout/-k | gtimeout/-s | gtimeout/-k | arch/-arch | arch/-e | arch/-d | \
          script/-F | script/-t | script/-T | script/-I | script/-O | script/-B | script/-E | unbuffer/-p) i=$((i + 2)) ;;
        script/-c | script/--command | script/-[!-]*c)
          # GNU script -c CMD [FILE]: CMD is a shell command
          shopt -u nocasematch
          shell_check "${args[i + 1]-}" 0 $((depth + 1))
          return 0
          ;;
        */-*) i=$((i + 1)) ;;
        *) break ;;
        esac
      done
      case $x in
      timeout | gtimeout)
        case ${args[i]-} in
        [0-9]*) i=$((i + 1)) ;;
        esac
        ;;
      script)
        # BSD script [options] FILE CMD...: the first operand is the typescript file
        i=$((i + 1))
        ;;
      esac
      ;;
    xargs)
      xargs=1
      i=$((i + 1))
      while [ "$i" -lt "$n" ]; do
        case ${args[i]} in
        -a | --arg-file)
          xargs_file=${args[i + 1]-}
          i=$((i + 2))
          ;;
        --arg-file=*)
          xargs_file=${args[i]#*=}
          i=$((i + 1))
          ;;
        -n | -I | -L | -P | -d | -s | -E | -J | -R | -S) i=$((i + 2)) ;;
        -*) i=$((i + 1)) ;;
        *) break ;;
        esac
      done
      ;;
    op | doppler | aws-vault | dotenv | dotenvx | dotenv-cli | direnv | chamber | infisical | teller | envconsul | summon | \
      sops | berglas | railway | ksm | bws)
      # secret-injecting launchers are transparent: check the command they run
      if ! launcher_skip "$w" "$i"; then break; fi
      if [ -n "$DENY" ]; then
        shopt -u nocasematch
        return 0
      fi
      if [ "$LAUNCH_NEXT" -lt 0 ]; then
        shopt -u nocasematch
        return 0
      fi
      i=$LAUNCH_NEXT
      ;;
    env | env.exe)
      j=$((i + 1))
      while [ "$j" -lt "$n" ]; do
        x=${args[j]#$'\005'}
        case $x in
        -u | --unset | -C | --chdir | -S | --split-string | -P) j=$((j + 2)) ;;
        -* | [A-Za-z_]*=*) j=$((j + 1)) ;;
        *) break ;;
        esac
      done
      if [ "$j" -ge "$n" ]; then
        shopt -u nocasematch
        deny_dump env
        return 0
      fi
      i=$j
      ;;
    *) break ;;
    esac
  done
  shopt -u nocasematch
  if [ "$i" -ge "$n" ]; then return 0; fi
  # archivers and copiers that read file names from stdin or a list file are list consumers, like xargs:
  # cpio -o/-p, tar -T FILE|-, zip -@, rsync --files-from=FILE|-
  LIST_CONSUMER=""
  list_consumer_check
  if [ -n "$LIST_CONSUMER" ]; then xargs=1; fi
  if [ "$xargs" -eq 1 ]; then
    for w in ${hstrings[@]+"${hstrings[@]}"}; do
      if names_hit "$w"; then
        deny_xargs "$SG_HIT" "${args[i]#$'\005'}"
        return 0
      fi
    done
    # xargs CMD < list.txt, xargs -a list.txt CMD: the names come from a file; a small one is read and checked
    x=${args[i]#$'\005'}
    x=${x##*/}
    if ! is_nonreader "$x" && ! is_echo "$x"; then
      # a list consumer reads its stdin only when the list comes from "-" (cpio and zip -@ always do)
      for w in "$xargs_file" "$stdin_file"; do
        if [ -n "$w" ] && list_file_hit "$w"; then
          deny_xargs "$SG_HIT (listed in ${w#$'\005'})" "$x"
          return 0
        fi
      done
    fi
  fi

  cmdword=${args[i]#$'\005'}
  base=${cmdword##*/}
  base=${base//\\//}
  base=${base##*/}
  rest=()
  if [ $((i + 1)) -lt "$n" ]; then rest=("${args[@]:i+1}"); fi
  case $base in
  cd | pushd)
    if [ "${#rest[@]}" -eq 0 ]; then
      CMD_BASE=${HOME:-$CMD_BASE}
    else
      x=${rest[${#rest[@]} - 1]#$'\005'}
      case $x in
      - | *'$'* | *'`'* | *'*'* | *'?'* | *'['*) CMD_BASE_UNKNOWN=1 ;;
      *)
        norm_path "$x"
        CMD_BASE=$NORM_ABS
        ;;
      esac
    fi
    ;;
  esac
  xtrace_check "$base" ${rest[@]+"${rest[@]}"}
  CONSUME_OFF=0
  case " ${rest[*]-} " in
  *" --dry-run"* | *" -o "* | *" -o"[a-z]* | *" --output"*) CONSUME_OFF=1 ;;
  esac
  # command-level facts for the conservative rule evaluated in shell_check (see command_rule)
  case $cmdword in
  *'$'* | *[[:space:]]*)
    cl_expcmd=1
    data_word "$cmdword"
    ;;
  esac
  GP_PROBE=0
  case $base in
  grep | egrep | fgrep | zgrep | ggrep | ug | ugrep)
    # parsed before the data words are collected: grep -q '^NAME=' .env names .env without reading a value
    grep_parse ${rest[@]+"${rest[@]}"}
    if [ -n "$DENY" ]; then return 0; fi
    case $base in ug | ugrep) GP_PROBE=0 ;; esac
    ;;
  esac
  if [ "$GP_PROBE" -eq 0 ] && { is_reader "$base" || is_interp "$base" || is_shell "$base" || [ "$xargs" -eq 1 ]; }; then
    cl_reader=1
    for w in ${rest[@]+"${rest[@]}"}; do
      case $w in
      *'$'*) if [ "${#cl_unres[@]}" -lt 50 ]; then cl_unres[${#cl_unres[@]}]=${w#$'\005'}; fi ;;
      esac
    done
  fi
  case $base in
  grep | egrep | fgrep | zgrep | ggrep | ug | ugrep | rg | ag | ack | jq | yq | gojq | jaq)
    # the first operand is a search pattern or a jq filter (text, not a file name)
    COLLECT_SKIP_OPERAND=1
    ;;
  *) COLLECT_SKIP_OPERAND=0 ;;
  esac
  case $base/${rest[0]-} in
  # openssl x509/verify/crl/s_client read certificates (public): their arguments are not secret data
  openssl/x509 | openssl/verify | openssl/crl | openssl/s_client | openssl/s_server) ;;
  *) if [ "$GP_PROBE" -eq 0 ]; then collect_data ${rest[@]+"${rest[@]}"}; fi ;;
  esac
  local norm
  norm="$base${rest[*]+ ${rest[*]}}"
  norm=${norm//$'\005'/}

  local lbase=$base
  if [ "$PS_MODE" -eq 1 ]; then lbase=$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]'); fi
  shopt -s nocasematch
  # 1. environment dumps
  if sg_cmd_match DUMP "$norm"; then
    shopt -u nocasematch
    deny_dump "$base"
    return 0
  fi
  shopt -s nocasematch
  case $lbase in
  declare | typeset | readonly)
    shopt -u nocasematch
    declare_check "$base" ${rest[@]+"${rest[@]}"}
    if [ -n "$DENY" ]; then return 0; fi
    shopt -s nocasematch
    ;;
  docker | podman | nerdctl | kubectl | oc | docker-compose)
    # run|exec ... sh -c CODE: the code runs with the injected secrets, so it is checked as a command
    local seen=0 shc=0
    for w in ${rest[@]+"${rest[@]}"}; do
      if [ "$shc" -eq 2 ]; then
        shopt -u nocasematch
        shell_check "$w" 0 $((depth + 1))
        if [ -n "$DENY" ]; then return 0; fi
        shopt -s nocasematch
        shc=0
        continue
      fi
      case $w in
      sh | bash | zsh | dash | ash) if [ "$seen" -eq 1 ]; then shc=1; fi ;;
      -c) if [ "$shc" -eq 1 ]; then shc=2; fi ;;
      esac
      case $w in
      run | exec) seen=1 ;;
      env | printenv | set | env.exe)
        if [ "$seen" -eq 1 ]; then
          shopt -u nocasematch
          deny_dump "$base $w"
          return 0
        fi
        ;;
      esac
    done
    ;;
  esac
  # 2. printers of stored secrets
  local listing=0
  case " $norm " in
  *" config "*)
    case " $norm " in *" --services "* | *" --volumes "* | *" --profiles "* | *" --images "* | *" --networks "* | *" -q "* | *" --quiet "* | *" --hash "*) listing=1 ;; esac
    ;;
  esac
  if [ "$listing" -eq 0 ] && { sg_cmd_match PRINTER "$norm" || pass_prints "$lbase" ${rest[@]+"${rest[@]}"}; }; then
    shopt -u nocasematch
    if [ "$ty" = C ]; then
      subst_printer=1
    elif [ "$stdout_null" -eq 1 ]; then
      :
    elif [[ $next == ?$'\037'P* ]] && pipe_consumer "$next"; then
      pipe_prn=1
    else
      deny_printer "$base"
      return 0
    fi
    shopt -s nocasematch
  fi
  shopt -s nocasematch

  # 3. echo/printf of secret-named variables; PowerShell expression statements
  if is_echo "$lbase"; then
    for w in ${rest[@]+"${rest[@]}"}; do
      if var_hit "$w"; then
        shopt -u nocasematch
        deny_var "$base" "$VAR_HIT"
        return 0
      fi
    done
  fi
  if [ "$PS_MODE" -eq 1 ] && [[ $cmdword == \$* ]] && var_hit "$cmdword"; then
    shopt -u nocasematch
    deny_var "$cmdword" "$VAR_HIT"
    return 0
  fi
  shopt -s nocasematch

  # 3b. a loop variable that holds a secret file name (for f in .env; do cat "$f"; ls -a | while read f; ...)
  if [ -n "$loop_var" ] && ! is_nonreader "$lbase" && ! is_echo "$lbase"; then
    for w in ${rest[@]+"${rest[@]}"}; do
      case $w in
      *"\$$loop_var"* | *"\${$loop_var}"*)
        shopt -u nocasematch
        if [ -n "$loop_name" ]; then
          deny_path "$loop_name"
          return 0
        fi
        SW_INC=(${loop_names[@]+"${loop_names[@]}"})
        SW_EXC=()
        SW_EXD=()
        SW_NOHIDDEN=$loop_nohidden
        SW_MAXDEPTH=$loop_depth
        SW_LINKTYPE=l
        for x in ${loop_roots[@]+"${loop_roots[@]}"}; do
          if sweep_hit "$x"; then
            SW_NOHIDDEN=0
            SW_MAXDEPTH=6
            SW_LINKTYPE=b
            deny_xargs "$SG_HIT" "$base (in a while-read loop)"
            return 0
          fi
        done
        SW_NOHIDDEN=0
        SW_MAXDEPTH=6
        SW_LINKTYPE=b
        shopt -s nocasematch
        ;;
      esac
    done
  fi
  if [ "$lbase" = read ] || [ "$lbase" = mapfile ] || [ "$lbase" = readarray ]; then cl_read=1; fi
  if [ "$lbase" = read ] && [ "$sep" = P ] && { [ "$pipe_hit" -eq 1 ] || [ "${#pipe_roots[@]}" -gt 0 ]; }; then
    for w in ${rest[@]+"${rest[@]}"}; do
      case $w in
      -*) ;;
      *) loop_var=$w ;;
      esac
    done
    loop_name=""
    if [ "$pipe_hit" -eq 1 ]; then loop_name=$pipe_name; fi
    loop_roots=(${pipe_roots[@]+"${pipe_roots[@]}"})
    loop_names=(${pipe_names[@]+"${pipe_names[@]}"})
    loop_nohidden=$pipe_nohidden
    loop_depth=$pipe_depth
    shopt -u nocasematch
    return 0
  fi
  if { is_shell "$lbase" || is_interp "$lbase"; } && [ "${#hstrings[@]}" -gt 0 ]; then
    for w in "${hstrings[@]}"; do
      shopt -u nocasematch
      if is_shell "$lbase"; then shell_check "$w" 0 $((depth + 1)); else code_check "$w" "$base"; fi
      if [ -n "$DENY" ]; then return 0; fi
    done
    shopt -s nocasematch
  fi
  if [[ $cmdword == *'$()'* ]] && [ -n "$subst_echo" ]; then
    # the command name itself comes from $(echo ...): check what it would run
    shopt -u nocasematch
    shell_check "$subst_echo ${rest[*]-}" 0 $((depth + 1))
    if [ -n "$DENY" ]; then return 0; fi
    shopt -s nocasematch
  fi

  # 4. a $(...) feeding this command
  if [[ "${rest[*]-}" == *'$()'* ]] || [[ $cmdword == *'$()'* ]]; then
    if [ "$subst_hit" -eq 1 ] && ! is_nonreader "$lbase" && ! is_echo "$lbase"; then
      shopt -u nocasematch
      deny_other "a command substitution passes a secret file name to \"$base\"."
      return 0
    fi
    if [ "$subst_printer" -eq 1 ] && is_display "$lbase"; then
      shopt -u nocasematch
      deny_printer "$base \$(...)"
      return 0
    fi
    if [ "$subst_gitls" -eq 1 ] && ! is_nonreader "$lbase" && ! is_echo "$lbase"; then
      shopt -u nocasematch
      if gitls_hit ${subst_gitls_paths[@]+"${subst_gitls_paths[@]}"}; then
        deny_other "a command substitution lists $SG_HIT, a file git tracks, for \"$base\" to read."
        return 0
      fi
      shopt -s nocasematch
    fi
    if ! is_nonreader "$lbase" && ! is_echo "$lbase"; then
      cl_pipenames=1
      for x in ${subst_lists[@]+"${subst_lists[@]}"}; do
        shopt -u nocasematch
        if list_file_hit "$x"; then
          deny_other "a command substitution prints the file names in ${x#$'\005'}, which include $SG_HIT, for \"$base\" to read."
          return 0
        fi
        shopt -s nocasematch
      done
    fi
    # $(ls -A), $(git ls-files -o), $(find .): names from a lister feed this command
    if [ "${#subst_roots[@]}" -gt 0 ] && ! is_nonreader "$lbase" && ! is_echo "$lbase"; then
      shopt -u nocasematch
      SW_INC=(${subst_names[@]+"${subst_names[@]}"})
      SW_EXC=()
      SW_EXD=()
      SW_NOHIDDEN=$subst_nohidden
      SW_MAXDEPTH=$subst_depth
      SW_LINKTYPE=l
      for x in "${subst_roots[@]}"; do
        if sweep_hit "$x"; then
          SW_NOHIDDEN=0
          SW_MAXDEPTH=6
          SW_LINKTYPE=b
          deny_other "a command substitution lists $SG_HIT for \"$base\" to read."
          return 0
        fi
      done
      SW_NOHIDDEN=0
      SW_MAXDEPTH=6
      SW_LINKTYPE=b
      shopt -s nocasematch
    fi
  fi
  if [ "$ty" = S ]; then
    subst_gitls=0
    subst_gitls_paths=()
    subst_lists=()
    subst_hit=0
    subst_printer=0
    subst_echo=""
    subst_roots=()
    subst_names=()
  fi

  # 5. pipeline consumers
  if [ "$sep" = P ]; then
    if [ "$pipe_decoder" -eq 1 ] && { is_shell "$lbase" || is_interp "$lbase" || [ "$lbase" = eval ] || [ "$lbase" = source ] || [ "$lbase" = . ]; }; then
      shopt -u nocasematch
      deny_other "decoded data is piped into \"$base\", which cannot be checked. Run the decoded command directly."
      return 0
    fi
    if [ -n "$pipe_echo" ] && only_options ${rest[@]+"${rest[@]}"}; then
      if is_shell "$lbase"; then
        shopt -u nocasematch
        shell_check "$pipe_echo" 0 $((depth + 1))
        if [ -n "$DENY" ]; then return 0; fi
        shopt -s nocasematch
      elif is_interp "$lbase"; then
        shopt -u nocasematch
        code_check "$pipe_echo" "$base"
        if [ -n "$DENY" ]; then return 0; fi
        shopt -s nocasematch
      fi
    fi
    if [ "$xargs" -eq 1 ] || is_shell "$lbase" || is_interp "$lbase" || [ "$lbase" = read ] || [ "$lbase" = eval ] ||
      [ "$lbase" = source ] || [ "$lbase" = . ]; then
      cl_pipenames=1
    fi
    if [ "$xargs" -eq 1 ] && ! is_nonreader "$lbase" && ! is_echo "$lbase"; then
      if [ "$pipe_hit" -eq 1 ]; then
        shopt -u nocasematch
        deny_xargs "$pipe_name" "$base"
        return 0
      fi
      for x in ${pipe_lists[@]+"${pipe_lists[@]}"}; do
        shopt -u nocasematch
        if list_file_hit "$x"; then
          deny_xargs "$SG_HIT (listed in ${x#$'\005'})" "$base"
          return 0
        fi
        shopt -s nocasematch
      done
      if [ "$pipe_gitls" -eq 1 ]; then
        shopt -u nocasematch
        if gitls_hit ${pipe_gitls_paths[@]+"${pipe_gitls_paths[@]}"}; then
          deny_xargs "$SG_HIT (tracked by git)" "$base"
          return 0
        fi
        shopt -s nocasematch
      fi
      if [ "${#pipe_roots[@]}" -gt 0 ]; then
        SW_INC=(${pipe_names[@]+"${pipe_names[@]}"})
        SW_EXC=()
        SW_EXD=()
        SW_NOHIDDEN=$pipe_nohidden
        SW_MAXDEPTH=$pipe_depth
        SW_LINKTYPE=l
        for w in "${pipe_roots[@]}"; do
          shopt -u nocasematch
          if sweep_hit "$w"; then
            SW_NOHIDDEN=0
            SW_MAXDEPTH=6
            SW_LINKTYPE=b
            deny_xargs "$SG_HIT" "$base"
            return 0
          fi
        done
        SW_NOHIDDEN=0
        SW_MAXDEPTH=6
        SW_LINKTYPE=b
        shopt -s nocasematch
      fi
    fi
  fi
  shopt -u nocasematch

  # 6. per-command rules
  local tracked=0
  case $lbase in
  sh | bash | zsh | dash | ksh | mksh | fish)
    j=0
    while [ "$j" -lt "${#rest[@]}" ]; do
      w=${rest[j]}
      j=$((j + 1))
      case $w in
      -c | -[a-zA-Z]*c | -[a-zA-Z]*c[a-zA-Z]*)
        shell_check "${rest[j]-}" 0 $((depth + 1))
        if [ -n "$DENY" ]; then return 0; fi
        j=$((j + 1))
        ;;
      -*) ;;
      *)
        if arg_hit "$w"; then
          deny_path "$SG_HIT"
          return 0
        fi
        ;;
      esac
    done
    ;;
  pwsh | powershell | powershell.exe | pwsh.exe)
    j=0
    while [ "$j" -lt "${#rest[@]}" ]; do
      w=${rest[j]}
      j=$((j + 1))
      shopt -s nocasematch
      case $w in
      -c | -command | -commandwithargs)
        shopt -u nocasematch
        shell_check "${rest[*]:j}" 1 $((depth + 1))
        return 0
        ;;
      esac
      shopt -u nocasematch
    done
    default_args "$lbase" ${rest[@]+"${rest[@]}"}
    ;;
  eval)
    shell_check "${rest[*]-}" "$PS_MODE" $((depth + 1))
    ;;
  python | python[0-9]* | pypy* | node | nodejs | bun | deno | ruby | irb | perl | php | rscript | lua | luajit | osascript | tclsh)
    interp_check "$lbase" ${rest[@]+"${rest[@]}"}
    ;;
  awk | gawk | mawk | nawk)
    awk_check ${rest[@]+"${rest[@]}"}
    ;;
  jq | yq | gojq | jaq)
    jq_check ${rest[@]+"${rest[@]}"}
    ;;
  grep | egrep | fgrep | zgrep | ggrep | ug | ugrep)
    grep_check "$lbase" ${rest[@]+"${rest[@]}"}
    if [ -n "$DENY" ]; then return 0; fi
    if [ "${#LIST_ROOTS[@]}" -gt 0 ]; then
      pipe_roots=("${LIST_ROOTS[@]}")
      pipe_names=()
      pipe_nohidden=$LIST_NOHIDDEN
      pipe_depth=6
    fi
    tracked=1
    ;;
  rg | ag | ack)
    rg_check "$lbase" ${rest[@]+"${rest[@]}"}
    if [ "${#LIST_ROOTS[@]}" -gt 0 ]; then
      pipe_roots=("${LIST_ROOTS[@]}")
      pipe_names=()
      pipe_nohidden=$LIST_NOHIDDEN
      pipe_depth=6
    fi
    ;;
  tar | gtar | bsdtar)
    tar_check ${rest[@]+"${rest[@]}"}
    ;;
  diff | gdiff)
    case " ${rest[*]-} " in
    *" -r"* | *" -R"* | *" --recursive "* | *" -"[a-zA-Z]*r*)
      for w in ${rest[@]+"${rest[@]}"}; do
        w=${w#$'\005'}
        case $w in -*) continue ;; esac
        if [ -d "$w" ]; then
          SW_INC=()
          SW_EXC=()
          SW_EXD=()
          if sweep_hit "$w"; then
            deny_sweep "diff -r" "$SG_HIT"
            break
          fi
        fi
      done
      ;;
    esac
    if [ -z "$DENY" ]; then default_args "$lbase" ${rest[@]+"${rest[@]}"}; fi
    ;;
  ps)
    for w in ${rest[@]+"${rest[@]}"}; do
      case $w in
      -*E*)
        deny_dump "ps -E"
        break
        ;;
      esac
    done
    ;;
  find | gfind)
    find_check ${rest[@]+"${rest[@]}"}
    pipe_roots=(${FIND_ROOTS[@]+"${FIND_ROOTS[@]}"})
    pipe_names=(${FIND_NAMES[@]+"${FIND_NAMES[@]}"})
    pipe_nohidden=0
    pipe_depth=$FIND_MAXDEPTH
    if [ "$pipe_depth" -lt 1 ]; then pipe_depth=1; fi
    tracked=1
    ;;
  ls | gls | eza | exa | lsd | fd | fdfind)
    # listers: names only, but a pipe into "xargs <reader>" reads every file they list
    lister_roots "$lbase" ${rest[@]+"${rest[@]}"}
    ;;
  git)
    git_check ${rest[@]+"${rest[@]}"}
    case " ${rest[*]-} " in
    *" ls-files "*)
      # tracked files only, unless untracked (-o) or ignored (-i) files are listed
      case " ${rest[*]-} " in
      *" -o "* | *" --others "* | *" -i "* | *" --ignored "* | *" -oi "* | *" -io "*)
        pipe_roots=(.)
        pipe_names=()
        pipe_nohidden=0
        pipe_depth=6
        ;;
      *)
        # tracked files: a committed secret file is listed too, so a reader fed from here is checked against
        # the real list (gitls_hit), run only then
        pipe_gitls=1
        pipe_gitls_paths=()
        x=0
        for w in ${rest[@]+"${rest[@]}"}; do
          w=${w#$'\005'}
          if [ "$x" -eq 1 ]; then
            case $w in -*) ;; *) pipe_gitls_paths[${#pipe_gitls_paths[@]}]=$w ;; esac
          fi
          if [ "$w" = ls-files ]; then x=1; fi
        done
        ;;
      esac
      ;;
    esac
    ;;
  cp | mv | ln | install | gcp | gmv)
    # sources only: "cp .env.example .env" bootstraps a template and reads no secret
    local -a srcs
    srcs=()
    for w in ${rest[@]+"${rest[@]}"}; do
      case $w in
      -*) ;;
      *) srcs[${#srcs[@]}]=$w ;;
      esac
    done
    if [ "${#srcs[@]}" -gt 1 ]; then
      unset "srcs[${#srcs[@]}-1]"
      default_args "$lbase" ${srcs[@]+"${srcs[@]}"}
    fi
    settings_writer_check "$lbase" ${rest[@]+"${rest[@]}"}
    case $lbase in
    cp | gcp | mv | gmv) if [ -z "$DENY" ]; then copy_taint "$lbase" ${rest[@]+"${rest[@]}"}; fi ;;
    esac
    ;;
  rsync | ditto | zip)
    default_args "$lbase" ${rest[@]+"${rest[@]}"}
    if [ -z "$DENY" ]; then copy_taint "$lbase" ${rest[@]+"${rest[@]}"}; fi
    ;;
  base64 | gbase64 | xxd | openssl)
    for w in ${rest[@]+"${rest[@]}"}; do
      case $w in
      -d | -D | --decode | -r | -revert | -di | -dw0) pipe_decoder=1 ;;
      esac
    done
    # openssl subcommands that read certificates print no private key material. Key generation (genrsa, genpkey,
    # ecparam -genkey, req -newkey) prints the new private key unless it goes to a file (-out / -keyout, or
    # stdout redirected), so without one it is denied.
    case $lbase/${rest[0]-} in
    openssl/x509 | openssl/verify | openssl/crl | openssl/s_client | openssl/s_server | openssl/rand | openssl/version | \
      openssl/ciphers | openssl/dgst) ;;
    openssl/genrsa | openssl/genpkey | openssl/ecparam | openssl/req)
      x=" ${rest[*]-} "
      local genkey=0
      case $lbase/${rest[0]-} in
      openssl/genrsa | openssl/genpkey) genkey=1 ;;
      openssl/ecparam) case $x in *" -genkey "*) genkey=1 ;; esac ;;
      openssl/req) case $x in *" -newkey "*) genkey=1 ;; esac ;;
      esac
      if [ "$genkey" -eq 1 ] && [ "$stdout_file" -eq 0 ]; then
        case $lbase/${rest[0]-} in
        openssl/req) case $x in *" -keyout "*) ;; *) deny_printer "openssl ${rest[0]} without -keyout" ;; esac ;;
        *) case $x in *" -out "*) ;; *) deny_printer "openssl ${rest[0]} without -out" ;; esac ;;
        esac
      fi
      ;;
    *) default_args "$lbase" ${rest[@]+"${rest[@]}"} ;;
    esac
    ;;
  *)
    if is_echo "$lbase"; then
      pipe_echo=${rest[*]-}
      pipe_echo=${pipe_echo//$'\005'/}
    elif is_nonreader "$lbase"; then
      :
    else
      default_args "$lbase" ${rest[@]+"${rest[@]}"}
    fi
    case $lbase in
    tee | rm | truncate | sed | gsed | perl | chmod) settings_writer_check "$lbase" ${rest[@]+"${rest[@]}"} ;;
    esac
    ;;
  esac
  if [ -n "$DENY" ]; then return 0; fi

  # names listed inside $(...) feed the outer command
  if [ "$ty" = C ]; then
    if is_echo "$lbase"; then subst_echo=$pipe_echo; fi
    if [ "$pipe_gitls" -eq 1 ]; then
      subst_gitls=1
      subst_gitls_paths=(${pipe_gitls_paths[@]+"${pipe_gitls_paths[@]}"})
    fi
    if [ "${#pipe_roots[@]}" -gt 0 ]; then
      subst_roots=("${pipe_roots[@]}")
      subst_names=(${pipe_names[@]+"${pipe_names[@]}"})
      subst_nohidden=$pipe_nohidden
      subst_depth=$pipe_depth
    fi
  fi

  # cat/head/tail/sort/... of a list file whose output feeds xargs, a list consumer, a read loop or $(...): the names
  # it prints are those in the file (list_file_hit reads it when the consumer is a reader)
  if { [[ $next == ?$'\037'P* ]] || [ "$ty" = C ]; }; then
    case $lbase in
    cat | tac | head | tail | sort | uniq | cut | grep | egrep | fgrep | sed | gsed | awk | gawk | nl | tr)
      for w in ${rest[@]+"${rest[@]}"} "$stdin_file"; do
        case ${w#$'\005'} in '' | -*) continue ;; esac
        if [ "${#pipe_lists[@]}" -lt 8 ]; then pipe_lists[${#pipe_lists[@]}]=$w; fi
      done
      if [ "$ty" = C ]; then subst_lists=(${pipe_lists[@]+"${pipe_lists[@]}"}); fi
      ;;
    esac
  fi

  # a stored secret piped into a consumer that writes it to a file (| install -m 600 /dev/stdin token.txt, | sponge f):
  # the files it names, and where its output goes, now hold the secret
  if [ "$pipe_prn" -eq 1 ] && [ "$sep" = P ]; then
    pipe_prn=0
    for w in ${rest[@]+"${rest[@]}"}; do
      case ${w#$'\005'} in
      -*) ;;
      *) taint_add "$w" ;;
      esac
    done
    for w in ${f[@]+"${f[@]}"}; do
      case $w in $'\003'* | $'\006'*) taint_add "${w#?}" ;; esac
    done
  fi

  # 7. remember secret names flowing into a pipe or a substitution
  if [ "$tracked" -eq 0 ] || [ "$ty" = C ]; then
    if { [ "$ty" = C ] || [[ $next == ?$'\037'P* ]]; } && mentions_blocked ${rest[@]+"${rest[@]}"}; then
      pipe_hit=1
      pipe_name=$SG_HIT
      if [ "$ty" = C ]; then subst_hit=1; fi
    fi
  fi
  return 0
}

settings_writer_check() {
  local base=$1 w inplace=0
  shift
  case $base in
  sed | gsed | perl)
    for w in "$@"; do
      case $w in
      -i* | --in-place*) inplace=1 ;;
      esac
    done
    if [ "$inplace" -eq 0 ]; then return 0; fi
    ;;
  esac
  shopt -s nocasematch
  for w in "$@"; do
    w=${w#$'\005'}
    if [[ $w =~ $RE_SETTINGS ]]; then
      shopt -u nocasematch
      ask_settings "$w"
      return 0
    fi
  done
  shopt -u nocasematch
  return 0
}

# python -c, node -e/-p, ruby -e, perl -e, php -r, deno eval, osascript -e: check the code; path-check the rest.
interp_check() {
  local lang=$1 w j=0 n code=0
  shift
  local -a words
  words=("$@")
  n=${#words[@]}
  while [ "$j" -lt "$n" ]; do
    w=${words[j]}
    w=${w#$'\005'}
    j=$((j + 1))
    code=0
    case $lang in
    python* | pypy*) case $w in -c | -[A-Za-z]*c) code=1 ;; esac ;;
    node | nodejs | bun) case $w in -e | --eval | -p | --print | -pe | -ep) code=1 ;; --eval=* | --print=*)
      code_check "${w#*=}" "$lang"
      continue
      ;;
    esac ;;
    deno) case $w in eval) code=1 ;; esac ;;
    ruby | irb | rscript | lua | luajit | osascript) case $w in -e) code=1 ;; esac ;;
    perl) case $w in -e | -E | -[A-Za-z]*e | -[A-Za-z]*E) code=1 ;; esac ;;
    php) case $w in -r) code=1 ;; esac ;;
    esac
    if [ "$code" -eq 1 ]; then
      code_check "${words[j]-}" "$lang"
      j=$((j + 1))
      if [ -n "$DENY" ]; then return 0; fi
      continue
    fi
    if is_consume_flag "$w"; then
      j=$((j + 1))
      continue
    fi
    if is_consume_assign "$w"; then continue; fi
    if arg_hit "${words[j - 1]}"; then
      deny_path "$SG_HIT"
      return 0
    fi
  done
  return 0
}

# awk: the program is code (ENVIRON, getline from a secret file); the operands are files.
awk_check() {
  local w j=0 n prog=0
  local -a words
  words=("$@")
  n=${#words[@]}
  while [ "$j" -lt "$n" ]; do
    w=${words[j]}
    w=${w#$'\005'}
    j=$((j + 1))
    case $w in
    -F | -v)
      j=$((j + 1))
      continue
      ;;
    -f)
      prog=1
      if arg_hit "${words[j]-}"; then deny_path "$SG_HIT"; fi
      j=$((j + 1))
      continue
      ;;
    -?*) continue ;;
    esac
    if [ "$prog" -eq 0 ]; then
      prog=1
      code_check "$w" awk
      if [ -n "$DENY" ]; then return 0; fi
      continue
    fi
    if arg_hit "${words[j - 1]}"; then
      deny_path "$SG_HIT"
      return 0
    fi
  done
  return 0
}

# jq: the filter is jq code (env, $ENV); the operands are files.
jq_check() {
  local w j=0 n filt=0
  local -a words
  words=("$@")
  n=${#words[@]}
  while [ "$j" -lt "$n" ]; do
    w=${words[j]}
    w=${w#$'\005'}
    j=$((j + 1))
    case $w in
    --arg | --argjson)
      j=$((j + 2))
      continue
      ;;
    --slurpfile | --rawfile)
      if arg_hit "${words[j + 1]-}"; then deny_path "$SG_HIT"; fi
      j=$((j + 2))
      continue
      ;;
    -f | --from-file)
      filt=1
      if arg_hit "${words[j]-}"; then deny_path "$SG_HIT"; fi
      j=$((j + 1))
      continue
      ;;
    --indent | -L)
      j=$((j + 1))
      continue
      ;;
    -?*) continue ;;
    esac
    if [ "$filt" -eq 0 ]; then
      filt=1
      code_check "$w" jq
      if [ -n "$DENY" ]; then return 0; fi
      continue
    fi
    if arg_hit "${words[j - 1]}"; then
      deny_path "$SG_HIT"
      return 0
    fi
  done
  return 0
}

# ---------------------------------------------------------------- tool dispatch

# The Grep tool's type filter (ripgrep --type): the file globs of common ripgrep types (ripgrep 14.1's built-in
# list; tests/test_hooks.py checks it against the local rg --type-list). An unknown type keeps every candidate.
# Sets SW_TYPE_GLOBS (space-separated).
grep_type_globs() {
  SW_TYPE_GLOBS=""
  case $1 in
  c) SW_TYPE_GLOBS='*.[chH] *.[chH].in *.cats' ;;
  config) SW_TYPE_GLOBS='*.cfg *.conf *.config *.ini' ;;
  cpp) SW_TYPE_GLOBS='*.[ChH] *.[ChH].in *.[ch]pp *.[ch]pp.in *.[ch]xx *.[ch]xx.in *.cc *.cc.in *.hh *.hh.in *.inl' ;;
  cs) SW_TYPE_GLOBS='*.cs' ;;
  css) SW_TYPE_GLOBS='*.css *.scss' ;;
  csv) SW_TYPE_GLOBS='*.csv' ;;
  dart) SW_TYPE_GLOBS='*.dart' ;;
  go) SW_TYPE_GLOBS='*.go' ;;
  html) SW_TYPE_GLOBS='*.ejs *.htm *.html' ;;
  java) SW_TYPE_GLOBS='*.java *.jsp *.jspx *.properties' ;;
  js) SW_TYPE_GLOBS='*.cjs *.js *.jsx *.mjs *.vue' ;;
  json) SW_TYPE_GLOBS='*.json *.sarif composer.lock' ;;
  kotlin) SW_TYPE_GLOBS='*.kt *.kts' ;;
  lua) SW_TYPE_GLOBS='*.lua' ;;
  markdown | md) SW_TYPE_GLOBS='*.markdown *.md *.mdown *.mdwn *.mdx *.mkd *.mkdn' ;;
  php) SW_TYPE_GLOBS='*.php *.php3 *.php4 *.php5 *.php7 *.php8 *.pht *.phtml' ;;
  py) SW_TYPE_GLOBS='*.py *.pyi' ;;
  ruby) SW_TYPE_GLOBS='*.gemspec *.rb *.rbw .irbrc Gemfile Rakefile config.ru' ;;
  rust) SW_TYPE_GLOBS='*.rs' ;;
  scala) SW_TYPE_GLOBS='*.sbt *.scala' ;;
  sh) SW_TYPE_GLOBS='*.bash *.bashrc *.csh *.cshrc *.ksh *.kshrc *.sh *.tcsh *.zsh .bash_login .bash_logout .bash_profile .bashrc .cshrc .kshrc .login .logout .profile .tcshrc .zlogin .zlogout .zprofile .zshenv .zshrc bash_login bash_logout bash_profile bashrc profile zlogin zlogout zprofile zshenv zshrc' ;;
  sql) SW_TYPE_GLOBS='*.psql *.sql' ;;
  svelte) SW_TYPE_GLOBS='*.svelte' ;;
  swift) SW_TYPE_GLOBS='*.swift' ;;
  tf) SW_TYPE_GLOBS='*.auto.tfvars *.auto.tfvars.json *.terraform.lock.hcl *.terraformrc *.tf *.tf.json *.tfrc terraform.rc terraform.tfvars terraform.tfvars.json' ;;
  toml) SW_TYPE_GLOBS='*.toml Cargo.lock' ;;
  ts) SW_TYPE_GLOBS='*.cts *.mts *.ts *.tsx' ;;
  txt) SW_TYPE_GLOBS='*.txt' ;;
  vue) SW_TYPE_GLOBS='*.vue' ;;
  xml) SW_TYPE_GLOBS='*.dtd *.rng *.sch *.xhtml *.xjb *.xml *.xml.dist *.xsd *.xsl *.xslt' ;;
  yaml) SW_TYPE_GLOBS='*.yaml *.yml' ;;
  esac
}

file_path_check() {
  local p=$1 writes=$2
  p=${p//\\//}
  if path_hit_any "$p" || link_hit "$p"; then
    if [ "$writes" -eq 1 ]; then deny_write "$SG_HIT"; else deny_path "$SG_HIT"; fi
    return 0
  fi
  if [ "$writes" -eq 1 ]; then
    shopt -s nocasematch
    if [[ $p =~ $RE_SETTINGS ]]; then ask_settings "$p"; fi
    shopt -u nocasematch
  fi
  return 0
}

leaf_key() {
  LEAF=${1##*.}
}

# Size budget: a command longer than this is denied as too large to check (fixed, documented outcome), so a huge
# heredoc or one-liner cannot push the hook past its timeout.
MAX_COMMAND=262144
n_leaves=${#SG_KEYS[@]}
idx=0
# Malformed input is not a pass: a tool call whose input is not an object, or a shell call whose command is not a
# string, cannot be checked.
if [ "$SG_TI_TYPE" != object ]; then
  deny_other "its input is not a JSON object, so it cannot be checked."
fi
# A control character (other than tab, newline, carriage return) in a command or a path: the parsers remove such
# bytes so they cannot forge internal records, which means the string checked here would differ from the string
# that runs or the file that opens (echo \x01#; cat .env). So such a command or path is denied outright.
for _k in $SG_CTRL_KEYS; do
  _leaf=${_k##*.}
  case $_leaf in
  *[!0-9]*) ;;
  *)
    _leaf=${_k%.*}
    _leaf=${_leaf##*.}
    ;;
  esac
  case $SG_TOOL/$_leaf in
  Bash/* | PowerShell/* | Monitor/* | */command | */cmd | */script | */shell_command | */bash_command | */*path | */*paths | \
    */file | */files | */*file | */filename | */filenames | */uri | */uris | */url | */urls | */dir | */dirs | */directory | \
    */cwd | */source | */destination | */target | */src | */dest | */pattern | */glob)
    deny_other "its ${_leaf} contains a control character, so the text that would run (or the file that would open) is not the text that can be checked. Remove the control character."
    break
    ;;
  esac
done
case $SG_TOOL in
Read | Write | Edit | MultiEdit | NotebookEdit | Grep | Glob)
  for _k in $SG_NONSTR_KEYS; do
    case $_k in
    file_path | notebook_path | path | glob | pattern) deny_other "its $_k is not a string, so it cannot be checked." ;;
    esac
  done
  ;;
esac
case $SG_TOOL in
Bash | PowerShell)
  if [ "$SG_CMD_TYPE" != string ]; then deny_other "its command is not a string, so it cannot be checked."; fi
  ;;
Monitor)
  if [ "$SG_CMD_TYPE" != string ] && [ "$SG_CMD_TYPE" != null ]; then deny_other "its command is not a string, so it cannot be checked."; fi
  ;;
esac
case $SG_TOOL in
Bash | Monitor | PowerShell)
  ps=0
  if [ "$SG_TOOL" = PowerShell ]; then ps=1; fi
  while [ "$idx" -lt "$n_leaves" ] && [ -z "$DENY" ]; do
    leaf_key "${SG_KEYS[idx]}"
    if [ "$LEAF" = command ]; then
      if [ "${#SG_VALS[idx]}" -gt "$MAX_COMMAND" ]; then
        deny_other "the command is too large to check (over $((MAX_COMMAND / 1024)) KB). Write the script or data to a file with the Write tool and run the file instead."
      else
        case ${SG_VALS[idx]} in *GREP_OPTIONS* | *RIPGREP_CONFIG_PATH*) SG_NOEXEMPT=1 ;; esac
        zsh_glob_check "${SG_VALS[idx]}"
        if [ -z "$DENY" ]; then shell_check "${SG_VALS[idx]}" "$ps" 0; fi
      fi
    fi
    idx=$((idx + 1))
  done
  ;;
Read | Write | Edit | MultiEdit | NotebookEdit)
  writes=1
  if [ "$SG_TOOL" = Read ]; then writes=0; fi
  while [ "$idx" -lt "$n_leaves" ] && [ -z "$DENY" ]; do
    leaf_key "${SG_KEYS[idx]}"
    case $LEAF in
    file_path | notebook_path | path) file_path_check "${SG_VALS[idx]}" "$writes" ;;
    esac
    idx=$((idx + 1))
  done
  ;;
Grep | Glob)
  g_path=""
  g_glob=""
  g_type=""
  while [ "$idx" -lt "$n_leaves" ] && [ -z "$DENY" ]; do
    leaf_key "${SG_KEYS[idx]}"
    v=${SG_VALS[idx]}
    case $LEAF in
    path)
      g_path=$v
      if path_hit_any "$v" dir || sg_path_hit "${v%/}/" path || link_hit "$v"; then deny_path "$SG_HIT"; fi
      ;;
    glob)
      # positive globs that name a secret file are denied; negated ones (!.env*) exclude it
      g_glob=$v
      for x in ${v//,/ }; do
        case $x in
        '!'*) ;;
        *) if sg_path_hit "$x" path; then deny_path "$SG_HIT"; fi ;;
        esac
      done
      ;;
    type) g_type=$v ;;
    pattern)
      if [ "$SG_TOOL" = Glob ]; then
        if sg_path_hit "$v" path; then deny_path "$SG_HIT"; fi
      elif sg_path_hit "$v" text; then
        deny_path "$SG_HIT"
      fi
      ;;
    esac
    idx=$((idx + 1))
  done
  # The Grep tool searches hidden files. If its root holds secret files the call would search, keep the call but
  # exclude them (updatedInput with negated globs); if the caller's own glob still matches one, deny instead.
  # With a type filter too: ripgrep applies the negated globs on top of --type (checked with ripgrep 14.1), and only
  # secret files of that type (or inside a secret folder) make the call need them.
  if [ "$SG_TOOL" = Grep ] && [ -z "$DENY" ]; then
    SW_INC=()
    SW_EXC=()
    SW_EXD=()
    grep_type_globs "$g_type"
    if [ -n "$g_glob" ]; then
      for x in ${g_glob//,/ }; do
        case $x in
        '!'*) SW_EXC[${#SW_EXC[@]}]=${x#!} ;;
        *) SW_INC[${#SW_INC[@]}]=$x ;;
        esac
      done
    fi
    if sweep_hit "${g_path:-.}"; then
      if [ -n "$g_glob" ]; then
        deny_other "the glob $g_glob would also search $SG_HIT. Pass a path such as src/ or a glob such as *.ts that does not match secret files."
      else
        grep_neg_build
        GREP_EXCLUDE=$GREP_NEG
        for x in ${SG_EXTRA_GLOBS[@]+"${SG_EXTRA_GLOBS[@]}"}; do
          case $x in
          *[[:space:],]*) ;;
          *) GREP_EXCLUDE="$GREP_EXCLUDE !$x" ;;
          esac
        done
      fi
    fi
  fi
  ;;
*)
  # Any other tool, MCP included: every string leaf. Command-like fields are parsed as shell; other values without
  # whitespace are treated as paths or URLs. Free text (prompts, descriptions, queries) is not a path.
  while [ "$idx" -lt "$n_leaves" ] && [ -z "$DENY" ]; do
    leaf_key "${SG_KEYS[idx]}"
    v=${SG_VALS[idx]}
    # array elements (paths.0) count under their parent key
    k=$LEAF
    case $k in
    *[!0-9]*) ;;
    *)
      k=${SG_KEYS[idx]%.*}
      k=${k##*.}
      ;;
    esac
    shopt -s nocasematch
    case $k in
    command | cmd | script | shell_command | bash_command)
      shopt -u nocasematch
      case $v in *GREP_OPTIONS* | *RIPGREP_CONFIG_PATH*) SG_NOEXEMPT=1 ;; esac
      zsh_glob_check "$v"
      if [ -z "$DENY" ]; then shell_check "$v" 0 0; fi
      ;;
    *path | *paths | file | files | *file | filename | filenames | uri | uris | url | urls | dir | dirs | directory | \
      directories | cwd | source | sources | destination | target | src | dest)
      # path-like keys are always paths, spaces or not
      shopt -u nocasematch
      if arg_hit "$v"; then deny_path "$SG_HIT"; fi
      ;;
    *)
      shopt -u nocasematch
      case $v in
      *[[:space:]]*) ;;
      *)
        if sg_path_hit "$v" path || link_hit "$v"; then deny_path "$SG_HIT"; fi
        ;;
      esac
      ;;
    esac
    idx=$((idx + 1))
  done
  ;;
esac

if [ -n "$DENY" ]; then
  sg_emit_pre deny "$DENY"
elif [ -n "$ASK" ]; then
  sg_emit_pre ask "$ASK"
elif [ -n "$GREP_EXCLUDE" ]; then
  sg_emit_updated_glob "$GREP_EXCLUDE" "secret-guard excluded secret files (such as $SG_HIT) from this search by setting its glob. Refer to secrets by environment variable NAME; to search source code, pass a path such as src/ or a glob such as *.ts."
fi
sg_exit 0
