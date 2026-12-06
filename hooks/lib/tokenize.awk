# secret-guard: split a shell command into simple commands ("segments") of words.
#
# Portable POSIX awk (BSD awk on macOS, gawk, mawk). Reads the command text on stdin. Set -v ps=1 for PowerShell,
# where the backtick is an escape character, not command substitution.
#
# This is a lightweight tokeniser, not a shell: it is good enough to tell "env" the dump from "env FOO=bar cmd", and
# a file named as an argument from a file named in a commit message. What it does:
#   - splits on unquoted ; & && || | |& newline ( ) and on $( ... ), <( ... ), >( ... ) and `...`
#   - removes quotes and joins adjacent quoted parts (cat .e""nv -> cat .env); decodes $'\x2e' escapes
#   - expands $NAME and ${NAME} when NAME was assigned a literal earlier in the same command (f=.e; cat ${f}nv)
#   - marks redirection targets, here-strings and words with unquoted glob characters
#   - performs brace expansion on words with an unquoted { (cp -R {secrets,s2}, secrets{,2}, f{1..3}): each result is
#     a word of its own, as bash makes it (at most 64 per word)
#   - collects heredoc bodies and reports which commands were on the heredoc's line
#
# Output: one line per segment, fields separated by \037 (unit separator); newlines inside words become \036:
#   S \037 SEP \037 word \037 word ...    a top-level simple command
#   C \037 SEP \037 word ...              a simple command inside a substitution ($(...), `...`, <(...))
#   B \037 N \037 cmds \037 q \037 body   a heredoc body; cmds = command names on the heredoc's line; q = 1 when the
#                                         delimiter was quoted (no expansion in the body)
# SEP is P when the segment reads a pipe from the previous one, N otherwise.
# HAVE[] marks a word that exists although it may be empty (quotes, expansions); plain characters only grow CUR[],
# so a bare fd number before a redirection (2>) can be told apart from a quoted "2".
# Word prefixes: \002 input redirection target, \003 output redirection target, \004 here-string,
# \005 the word had an unquoted glob character (* ? [), \006 output redirection of a descriptor other than stdout
# (2> file). A redirection prefix comes before \005.

# Work budget: an expanded value over MAXVAL characters, more than MAXEXP expansions, MAXWORDS words, MAXSEG
# segments or nesting deeper than MAXDEPTH stops the analysis and prints one "X" record; the hook then denies the
# command as too complex to check (a fixed, documented outcome that keeps every input far inside the timeout).
BEGIN {
  MAXVAL = 4096; MAXEXP = 5000; MAXWORDS = 20000; MAXSEG = 1500; MAXDEPTH = 64
  OVER = 0; NEXP = 0; NWORDS = 0; NSEG = 0
  US = "\037"
  NL = "\036"
  HEX = "0123456789abcdef"
  nbody = 0
  bodymode = 0
}

{ buf = (NR > 1) ? buf "\n" $0 : $0 }

END {
  tokenize(buf, 0)
  if (OVER) { print "X"; exit }
  # heredoc bodies: report each one, then scan unquoted bodies for substitutions (they run)
  nb = nbody
  for (h = 1; h <= nb; h++) {
    body = bodytext[h]
    gsub(/\n/, NL, body)
    printf "B%sN%s%s%s%d%s%s\n", US, US, bodycmds[h], US, bodyq[h], US, body
  }
  bodymode = 1
  for (h = 1; h <= nb; h++) {
    if (!bodyq[h] && (index(bodytext[h], "$") || index(bodytext[h], "`"))) tokenize(bodytext[h], 1)
  }
  if (OVER) print "X"
}

function reset(lvl) {
  NW[lvl] = 0
  CUR[lvl] = ""
  HAVE[lvl] = 0
  DQ[lvl] = 0
  KIND[lvl] = ""
  SEP[lvl] = "N"
  RP[lvl] = 0
  GLOB[lvl] = 0
  BRACE[lvl] = 0
  ASSIGN[lvl] = 1
  PAREN[lvl] = 0
  DECL[lvl] = 0
  SETPOS[lvl] = 0
}

# Index of the first ch at or after position i in s, or 0. Scans only as far as needed, so the tokeniser stays
# linear on large inputs (no substr copies of the rest of the command).
function findch(s, i, n, ch) {
  while (i <= n) {
    if (substr(s, i, 1) == ch) return i
    i++
  }
  return 0
}

# Resolve the inside of ${...}: a known NAME, NAME[index], positional digits, ${NAME:-default} / ${NAME-default} /
# ${NAME:=default} (the default when NAME is unknown), ${!NAME} (indirect: becomes $VALUE so a secret name shows).
function brace_expand(inner,   name, op, def, m) {
  if ((inner ~ /^[A-Za-z_][A-Za-z0-9_]*$/ || inner ~ /^[0-9]+$/ || inner ~ /^[A-Za-z_][A-Za-z0-9_]*\[[^]]*\]$/) && (inner in V)) return getvar(inner)
  if (inner in BIG) OVER = 1
  if (inner ~ /^[A-Za-z_][A-Za-z0-9_]*:?[-=]/) {
    m = match(inner, /:?[-=]/)
    name = substr(inner, 1, RSTART - 1)
    op = substr(inner, RSTART, RLENGTH)
    def = substr(inner, RSTART + RLENGTH)
    if (name in V) return getvar(name)
    if (op ~ /=/) setvar(name, def)
    return def
  }
  if (inner ~ /^![A-Za-z_][A-Za-z0-9_]*$/ && (substr(inner, 2) in V)) return "$" V[substr(inner, 2)]
  # ${NAME:offset}, ${NAME%%pat}, ${NAME#pat}, ${NAME/a/b}, ${NAME^^}: treated as the value of NAME
  if (match(inner, /^[A-Za-z_][A-Za-z0-9_]*[:#%\/^,@]/)) {
    name = substr(inner, 1, RLENGTH - 1)
    if (name in V) return getvar(name)
  }
  return "${" inner "}"
}

# Brace expansion of word w, as bash does it before any other expansion: the first {...} holding a comma at its own
# level, or a sequence {a..b} / {a..b..step} (numbers or single letters), is replaced by each of its items, and the
# results are expanded again. A { after $ is a parameter expansion, not a brace list. Results go to BX[1..BXN]
# (at most 64; more marks the command as too complex).
function bexpand(w,   q, qn, item, i, n, c, lvl, st, inner, k, comma, parts, np, a, b, step, x, LET, RNG, seq, found, guard) {
  qn = 1; q[1] = w; BXN = 0; guard = 0
  while (qn > 0) {
    if (++guard > 512) { OVER = 1; break }
    item = q[qn]; qn--
    n = length(item); found = 0
    for (i = 1; i <= n && !found; i++) {
      if (substr(item, i, 1) != "{" || (i > 1 && substr(item, i - 1, 1) == "$")) continue
      lvl = 0; comma = 0
      for (k = i; k <= n; k++) {
        c = substr(item, k, 1)
        if (c == "{") lvl++
        else if (c == "}") { lvl--; if (lvl == 0) break }
        else if (c == "," && lvl == 1) comma = 1
      }
      if (k > n) continue
      inner = substr(item, i + 1, k - i - 1)
      seq = (inner ~ /^-?[0-9]+\.\.-?[0-9]+(\.\.-?[0-9]+)?$/ || inner ~ /^[A-Za-z]\.\.[A-Za-z]$/)
      if (!comma && !seq) continue
      found = 1
      np = 0
      if (comma) {
        lvl = 0; st = 1
        for (x = 1; x <= length(inner); x++) {
          c = substr(inner, x, 1)
          if (c == "{") lvl++
          else if (c == "}") lvl--
          else if (c == "," && lvl == 0) { parts[++np] = substr(inner, st, x - st); st = x + 1 }
        }
        parts[++np] = substr(inner, st)
      } else if (inner ~ /^[A-Za-z]/) {
        LET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz"
        a = index(LET, substr(inner, 1, 1)); b = index(LET, substr(inner, 4, 1))
        step = (a <= b) ? 1 : -1
        for (x = a; np < 65; x += step) { parts[++np] = substr(LET, x, 1); if (x == b) break }
      } else {
        split(inner, RNG, /\.\./)
        a = RNG[1] + 0; b = RNG[2] + 0; step = (3 in RNG) ? RNG[3] + 0 : 1
        if (step < 0) step = -step
        if (step == 0) step = 1
        if (a > b) step = -step
        for (x = a; np < 65; x += step) { parts[++np] = x ""; if ((step > 0 && x + step > b) || (step < 0 && x + step < b)) break }
      }
      for (x = np; x >= 1; x--) {
        if (qn + BXN >= 64) { OVER = 1; break }
        q[++qn] = substr(item, 1, i - 1) parts[x] substr(item, k + 1)
      }
    }
    if (!found) {
      if (BXN >= 64) { OVER = 1; break }
      BX[++BXN] = item
    }
  }
}

function endword(   w, eq, nm, k, words, nwords) {
  if (!HAVE[d] && CUR[d] == "") return
  # brace expansion (not in assignments, redirections or a lone {): every result becomes a word
  nwords = 1
  words[1] = CUR[d]
  if (BRACE[d] && RP[d] == 0 && CUR[d] != "{" && !((ASSIGN[d] || DECL[d]) && CUR[d] ~ /^[A-Za-z_][A-Za-z0-9_]*(\[[^]=]*\])?\+?=/)) {
    bexpand(CUR[d])
    if (BXN > 1) {
      nwords = BXN
      for (k = 1; k <= BXN; k++) words[k] = BX[k]
    }
  }
  if (nwords > 1) {
    for (k = 1; k < nwords; k++) {
      w = words[k]
      if (GLOB[d]) w = "\005" w
      NWORDS++
      if (NWORDS > MAXWORDS) OVER = 1
      NW[d]++
      W[d, NW[d]] = w
    }
    CUR[d] = words[nwords]
  }
  BRACE[d] = 0
  w = CUR[d]
  if (GLOB[d]) w = "\005" w
  if (RP[d] == 2) w = "\002" w
  else if (RP[d] == 3) w = "\003" w
  else if (RP[d] == 4) w = "\004" w
  else if (RP[d] == 5) w = "\006" w
  # assignments: leading NAME=value, and NAME=value after export/local/declare/typeset/readonly
  if (RP[d] == 0 && NW[d] == 0 && CUR[d] ~ /^(export|local|declare|typeset|readonly)$/) DECL[d] = 1
  if (RP[d] == 0 && NW[d] == 0 && CUR[d] == "set") SETPOS[d] = 1
  if (RP[d] == 0 && SETPOS[d] >= 2) {
    V[SETPOS[d] - 1] = CUR[d]
    SETPOS[d]++
  }
  if (RP[d] == 0 && SETPOS[d] == 1 && CUR[d] == "--") SETPOS[d] = 2
  if (RP[d] == 0 && (ASSIGN[d] || DECL[d]) && CUR[d] ~ /^[A-Za-z_][A-Za-z0-9_]*(\[[^]=]*\])?\+?=/) {
    eq = index(CUR[d], "=")
    # NAME+=value appends; NAME=() marks an array assignment whose elements were already recorded
    if (substr(CUR[d], eq - 1, 1) == "+") {
      nm = substr(CUR[d], 1, eq - 2)
      setvar(nm, ((nm in V) ? V[nm] : "") substr(CUR[d], eq + 1))
    } else if (substr(CUR[d], eq + 1) != "()") setvar(substr(CUR[d], 1, eq - 1), substr(CUR[d], eq + 1))
  } else if (RP[d] == 0 && CUR[d] !~ /^(then|do|else|elif|\{|!|time)$/) {
    ASSIGN[d] = 0
  }
  RP[d] = 0
  NWORDS++
  if (NWORDS > MAXWORDS) OVER = 1
  NW[d]++
  W[d, NW[d]] = w
  CUR[d] = ""
  HAVE[d] = 0
  GLOB[d] = 0
}

function emit(   line, k, w, first) {
  endword()
  if (NW[d] > 0) {
    first = ""
    line = ((d > 0) ? "C" : "S") US SEP[d]
    for (k = 1; k <= NW[d]; k++) {
      w = W[d, k]
      gsub(/\n/, NL, w)
      line = line US w
      if (first == "" && w !~ /^[A-Za-z_][A-Za-z0-9_]*=/ && w !~ /^[\002\003\004]/) first = w
    }
    if (!(bodymode && d == 0)) { print line; NSEG++; if (NSEG > MAXSEG) OVER = 1 }
    if (first != "") linecmds = linecmds " " first
  }
  NW[d] = 0
  SEP[d] = "N"
  ASSIGN[d] = 1
  DECL[d] = 0
  SETPOS[d] = 0
}

# Store a variable's value within the budget; an oversized value is not kept, and using it marks the command as too
# complex (so v=$v$v doubling cannot grow without bound).
function setvar(name, val) {
  if (length(val) > MAXVAL) { OVER = 1; delete V[name]; BIG[name] = 1; return }
  V[name] = val
}

# The value of a known variable, counted against the expansion budget.
function getvar(name) {
  NEXP++
  if (NEXP > MAXEXP) OVER = 1
  return V[name]
}

function push(kind) {
  if (d >= MAXDEPTH) { OVER = 1 }
  d++
  reset(d)
  KIND[d] = kind
}

function pop(   ispwd) {
  endword()
  # $(pwd) and `pwd` stand for the session directory: keep that knowledge as $PWD so paths built on it resolve
  ispwd = (NW[d] == 1 && W[d, 1] == "pwd") || (NW[d] == 2 && W[d, 1] == "pwd" && W[d, 2] ~ /^-[LP]$/)
  emit()
  d--
  CUR[d] = CUR[d] (ispwd ? "$PWD" : "$()")
  HAVE[d] = 1
}

function hexval(ch) {
  return index(HEX, tolower(ch)) - 1
}

# Decode an ANSI-C quoted string starting after $' at position i; sets ANSI_END to the index after the closing '.
function ansic(s, i, n,   out, c, c2, v, k, m) {
  out = ""
  while (i <= n) {
    c = substr(s, i, 1)
    if (c == "'") { ANSI_END = i + 1; return out }
    if (c == "\\" && i < n) {
      c2 = substr(s, i + 1, 1)
      if (c2 == "x" || c2 == "u" || c2 == "U") {
        # \xHH, \uHHHH, \UHHHHHHHH: ASCII results are kept, control and non-ASCII code points dropped
        m = (c2 == "x") ? 2 : ((c2 == "u") ? 4 : 8)
        v = 0; k = 0; i += 2
        while (k < m && i <= n && hexval(substr(s, i, 1)) >= 0) { v = v * 16 + hexval(substr(s, i, 1)); i++; k++ }
        if (v >= 32 && v < 127) out = out sprintf("%c", v)
        continue
      }
      if (c2 ~ /[0-7]/) {
        v = 0; k = 0; i += 1
        while (k < 3 && i <= n && substr(s, i, 1) ~ /[0-7]/) { v = v * 8 + substr(s, i, 1); i++; k++ }
        if (v >= 32 && v != 127) out = out sprintf("%c", v)
        continue
      }
      if (c2 == "n") out = out "\n"
      else if (c2 == "t") out = out "\t"
      else out = out c2
      i += 2
      continue
    }
    out = out c
    i++
  }
  ANSI_END = n + 1
  return out
}

# Read a heredoc delimiter word starting at i; sets HD_END, HD_QUOTED.
function hdword(s, i, n,   w, c) {
  w = ""
  HD_QUOTED = 0
  while (i <= n && substr(s, i, 1) ~ /[ \t]/) i++
  while (i <= n) {
    c = substr(s, i, 1)
    if (c ~ /[ \t\n;|&<>()]/) break
    if (c == "'" || c == "\"" || c == "\\") { HD_QUOTED = 1; i++; continue }
    w = w c
    i++
  }
  HD_END = i
  return w
}

function tokenize(s, startdq,   i, n, c, c2, j, name, inner, rest, h, pos, line, cmp, body, nl, fd, m, k, parts, bstart, bend) {
  d = 0
  reset(0)
  DQ[0] = startdq
  n = length(s)
  linecmds = ""
  npend = 0
  i = 1
  while (i <= n) {
    if (OVER) break
    c = substr(s, i, 1)
    c2 = substr(s, i + 1, 1)

    # a heredoc body is data: only its substitutions run, so skip everything else at the top level
    if (bodymode && d == 0 && c != "$" && c != "`" && c != "\\") { i++; continue }
    if (ps && c == "`") {
      if (c2 == "\n") { i += 2; continue }
      CUR[d] = CUR[d] c2; HAVE[d] = 1; i += 2; continue
    }
    if (c == "\\" && !ps) {
      if (DQ[d]) {
        if (c2 == "$" || c2 == "`" || c2 == "\"" || c2 == "\\") { CUR[d] = CUR[d] c2; i += 2; continue }
        if (c2 == "\n") { i += 2; continue }
        CUR[d] = CUR[d] c; i++; continue
      }
      if (c2 == "\n") { i += 2; continue }
      CUR[d] = CUR[d] c2; HAVE[d] = 1; i += 2; continue
    }
    if (c == "'" && !DQ[d]) {
      j = findch(s, i + 1, n, "'")
      if (j == 0) { CUR[d] = CUR[d] substr(s, i + 1); HAVE[d] = 1; i = n + 1; continue }
      CUR[d] = CUR[d] substr(s, i + 1, j - i - 1); HAVE[d] = 1; i = j + 1; continue
    }
    if (c == "\"") { DQ[d] = !DQ[d]; HAVE[d] = 1; i++; continue }
    if (c == "$") {
      if (c2 == "'" && !DQ[d] && !ps) {
        CUR[d] = CUR[d] ansic(s, i + 2, n); HAVE[d] = 1; i = ANSI_END; continue
      }
      if (c2 == "(") { push("("); i += 2; continue }
      if (c2 == "{") {
        j = findch(s, i + 2, n, "}")
        if (j > 0) {
          CUR[d] = CUR[d] brace_expand(substr(s, i + 2, j - i - 2))
          HAVE[d] = 1; i = j + 1; continue
        }
      }
      if (c2 ~ /[0-9]/) {
        if (c2 in V) CUR[d] = CUR[d] getvar(c2)
        else CUR[d] = CUR[d] "$" c2
        HAVE[d] = 1; i += 2; continue
      }
      if (c2 ~ /[A-Za-z_]/) {
        j = i + 1
        while (j <= n && substr(s, j, 1) ~ /[A-Za-z0-9_]/) j++
        name = substr(s, i + 1, j - i - 1)
        if (name in V) CUR[d] = CUR[d] getvar(name)
        else { if (name in BIG) OVER = 1; CUR[d] = CUR[d] "$" name }
        HAVE[d] = 1; i = j; continue
      }
      CUR[d] = CUR[d] c; i++; continue
    }
    if (c == "`" && !ps) {
      if (KIND[d] == "`") { pop(); i++; continue }
      push("`"); i++; continue
    }
    if (DQ[d]) {
      # a run of ordinary characters at once (appending one character at a time is quadratic in awk)
      j = i
      while (j <= n && index("\"\\$`", substr(s, j, 1)) == 0) j++
      if (j == i) j = i + 1
      CUR[d] = CUR[d] substr(s, i, j - i); i = j; continue
    }

    # unquoted
    if (c == " " || c == "\t") { endword(); i++; continue }
    if (c == "#" && CUR[d] == "" && !HAVE[d]) {
      while (i <= n && substr(s, i, 1) != "\n") i++
      continue
    }
    if (c == "\n") {
      emit()
      pos = i + 1
      for (h = 1; h <= npend; h++) {
        # the body is one substring of s (building it line by line would be quadratic)
        bstart = pos
        bend = n + 1
        while (pos <= n) {
          nl = findch(s, pos, n, "\n")
          line = (nl > 0) ? substr(s, pos, nl - pos) : substr(s, pos)
          cmp = line
          if (PSTRIP[h]) sub(/^\t+/, "", cmp)
          if (cmp == PDELIM[h]) { bend = pos; pos = (nl > 0) ? nl + 1 : n + 1; break }
          pos = (nl > 0) ? nl + 1 : n + 1
          bend = pos
        }
        body = substr(s, bstart, bend - bstart)
        nbody++
        bodytext[nbody] = body
        bodyq[nbody] = PQUOTED[h]
        bodycmds[nbody] = linecmds
      }
      npend = 0
      linecmds = ""
      i = pos
      continue
    }
    if (c == ";") { emit(); i++; continue }
    if (c == "&") {
      if (c2 == "&") { emit(); i += 2; continue }
      if (c2 == ">") {
        endword(); i += 2
        if (substr(s, i, 1) == ">") i++
        RP[d] = 3; continue
      }
      emit(); i++; continue
    }
    if (c == "|") {
      if (c2 == "|") { emit(); i += 2; continue }
      emit(); SEP[d] = "P"; i++
      if (substr(s, i, 1) == "&") i++
      continue
    }
    if (c == "<" || c == ">") {
      fd = ""
      if (CUR[d] ~ /^[0-9]+$/ && !HAVE[d]) { fd = CUR[d]; CUR[d] = "" }
      else endword()
      if (c2 == "(") { push("("); i += 2; continue }
      if (c == "<" && c2 == "<") {
        if (substr(s, i + 2, 1) == "<") { RP[d] = 4; i += 3; continue }
        i += 2
        npend++
        PSTRIP[npend] = 0
        if (substr(s, i, 1) == "-") { PSTRIP[npend] = 1; i++ }
        PDELIM[npend] = hdword(s, i, n)
        PQUOTED[npend] = HD_QUOTED
        i = HD_END
        continue
      }
      if (c2 == "&") {
        i += 2
        if (substr(s, i, 1) ~ /[0-9-]/) {
          while (i <= n && substr(s, i, 1) ~ /[0-9-]/) i++
          continue
        }
        RP[d] = (c == "<") ? 2 : 3; continue
      }
      if (c == "<") {
        i++
        if (substr(s, i, 1) == ">") i++
        RP[d] = 2; continue
      }
      i++
      if (substr(s, i, 1) == ">" || substr(s, i, 1) == "|") i++
      RP[d] = (fd != "" && fd != "1") ? 5 : 3; continue
    }
    if (c == "(" && CUR[d] ~ /^[A-Za-z_][A-Za-z0-9_]*=$/) {
      # array assignment NAME=(a b c): remember NAME, NAME[k] and NAME[@]; the elements are data, not commands
      name = substr(CUR[d], 1, length(CUR[d]) - 1)
      j = findch(s, i + 1, n, ")")
      if (j == 0) j = n + 1
      inner = substr(s, i + 1, j - i - 1)
      gsub(/["']/, "", inner)
      gsub(/[ \t\n]+/, " ", inner)
      sub(/^ /, "", inner)
      sub(/ $/, "", inner)
      m = split(inner, parts, " ")
      for (k = 1; k <= m && k <= 256; k++) setvar(name "[" (k - 1) "]", parts[k])
      setvar(name, (m > 0) ? parts[1] : "")
      setvar(name "[@]", inner)
      setvar(name "[*]", inner)
      CUR[d] = name "=()"
      HAVE[d] = 1
      i = j + 1
      continue
    }
    if (c == "(") { emit(); PAREN[d]++; i++; continue }
    if (c == ")") {
      if (d > 0 && KIND[d] == "(" && PAREN[d] == 0) { pop(); i++; continue }
      if (PAREN[d] > 0) { emit(); PAREN[d]--; i++; continue }
      # an unmatched ) closes a case pattern: drop the pattern words
      endword(); NW[d] = 0; SEP[d] = "N"; ASSIGN[d] = 1; i++; continue
    }
    if (c == "*" || c == "?" || c == "[") GLOB[d] = 1
    j = i + 1
    while (j <= n && index(" \t\n;&|<>()$`'\"\\#*?[", substr(s, j, 1)) == 0) j++
    if (index(substr(s, i, j - i), "{")) BRACE[d] = 1
    CUR[d] = CUR[d] substr(s, i, j - i); i = j
  }
  while (d > 0) pop()
  emit()
}
