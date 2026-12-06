"""The precompiled patterns (hooks/patterns/compiled.sh) and the shortcuts the hooks take with them.

- compiled.sh is up to date with the .txt sources (dev/compile_patterns.py --check);
- the hooks build the same regular expressions with and without it, plugin options included;
- the bare-word fast path in sg_path_hit is sound: every paths.txt pattern outside the "bare" set needs a dot or a
  slash in whatever it matches (proved on the regex syntax tree, not sampled);
- the command-name prefixes used to skip the dump and printer alternations are literal prefixes of every match;
- the Grep-tool type table is a superset of ripgrep's own type globs, when ripgrep is available.

Standard library only, Python 3.9+.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

try:  # Python 3.11+
    import re._parser as sre_parse  # type: ignore[import-not-found]
    from re._constants import (  # type: ignore[import-not-found]
        ANY,
        BRANCH,
        IN,
        LITERAL,
        MAX_REPEAT,
        MIN_REPEAT,
        NEGATE,
        RANGE,
        SUBPATTERN,
    )
except ImportError:  # Python 3.9, 3.10
    import sre_parse  # type: ignore[no-redef]
    from sre_constants import ANY, BRANCH, IN, LITERAL, MAX_REPEAT, MIN_REPEAT, NEGATE, RANGE, SUBPATTERN

ROOT = Path(__file__).resolve().parents[1]
HOOKS = ROOT / "hooks"
PATTERNS = HOOKS / "patterns"
BASH = "/bin/bash" if Path("/bin/bash").exists() else shutil.which("bash")

DUMP = r"""
set -euo pipefail
set -f
. "$1/hooks/lib/common.sh"
SG_CWD=/work/proj
sg_load_paths
sg_load_cmd_patterns
sg_load_sweep_names
sg_load_shapes
for v in SG_RE_BLOCK_PATH SG_RE_BLOCK_TEXT SG_RE_ALLOW SG_RE_FORCE SG_RE_BARE_PATH SG_RE_BARE_TEXT SG_PATH_FAST \
  RE_DUMP RE_PRINTER RE_CODE RE_JQCODE RE_SECRETNAME RE_DUMP_PFX RE_DUMP_REST RE_PRINTER_PFX RE_PRINTER_REST \
  SG_SHAPES_RE SG_COMPILED; do
  printf '%s=%s\0' "$v" "${!v}"
done
for v in FIND_EXPR SG_LINES_SWEEP SG_SHAPE_NAMES SG_SHAPE_RES SG_SHAPE_RED SG_SHAPE_SCOPE SG_EXTRA_GLOBS; do
  eval 'n=${#'"$v"'[@]}'
  i=0
  while [ "$i" -lt "$n" ]; do
    eval 'x=${'"$v"'[i]}'
    printf '%s[%s]=%s\0' "$v" "$i" "$x"
    i=$((i + 1))
  done
done
"""


def load(compiled: bool, options: dict | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_PLUGIN_OPTION_")}
    env.update(HOME="/home/dev", PWD="/work/proj")
    env.update(options or {})
    if not compiled:
        env["SG_NO_COMPILED"] = "1"
    proc = subprocess.run([BASH, "-c", DUMP, "dump", str(ROOT)], capture_output=True, env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode()
    out = {}
    for item in proc.stdout.decode().split("\0"):
        if item:
            key, _, value = item.partition("=")
            out[key] = value
    return out


def test_compiled_file_is_up_to_date():
    proc = subprocess.run(
        [sys.executable, "-B", str(ROOT / "dev" / "compile_patterns.py"), "--check"], capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_compiled_file_names_its_sources_hash():
    text = (PATTERNS / "compiled.sh").read_text(encoding="utf-8")
    assert re.search(r"^# sources-sha256: [0-9a-f]{64}$", text, re.M)


@pytest.mark.parametrize(
    "options",
    [
        {},
        {
            "CLAUDE_PLUGIN_OPTION_EXTRA_BLOCKED_PATHS": '["config/credentials.yml","*token*"]',
            "CLAUDE_PLUGIN_OPTION_ALLOWED_PATHS": "fixtures/fake.env",
        },
    ],
    ids=["no-options", "options"],
)
def test_compiled_and_source_patterns_are_identical(options):
    with_file = load(True, options)
    without = load(False, options)
    assert with_file.pop("SG_COMPILED") == "1" and without.pop("SG_COMPILED") == "0"
    assert with_file == without
    # %ROOT% is filled in at run time, with the session and home folders
    assert "%ROOT%" not in with_file["SG_RE_BLOCK_PATH"] and "^/work/proj/" in with_file["SG_RE_BLOCK_PATH"]
    assert "^/home/dev/" in with_file["SG_RE_BLOCK_PATH"]
    # plugin options turn the bare-word fast path off (a glob such as *token* needs no dot)
    assert with_file["SG_PATH_FAST"] == ("0" if options else "1")


# ------------------------------------------------------------------ the bare-word fast path is sound

NEEDED = {ord("."), ord("/")}


def _needs(seq) -> bool:
    """True when every string the parsed regex matches contains a dot or a slash."""
    for op, av in seq:
        if op is LITERAL and av in NEEDED:
            return True
        if op is IN:
            chars = set()
            exact = True
            for kind, val in av:
                if kind is LITERAL:
                    chars.add(val)
                elif kind is RANGE:
                    chars.update(range(val[0], val[1] + 1))
                else:  # NEGATE, CATEGORY: matches far more than a dot or a slash
                    exact = False
            if exact and chars and chars <= NEEDED:
                return True
        if op is SUBPATTERN and _needs(av[-1]):
            return True
        if op is BRANCH and all(_needs(branch) for branch in av[1]):
            return True
        if op in (MAX_REPEAT, MIN_REPEAT) and av[0] >= 1 and _needs(av[2]):
            return True
        if op is ANY or op is NEGATE:
            continue
    return False


def _expanded_lines():
    b, e = r"(^|[^A-Za-z0-9_.-])", r"($|[^A-Za-z0-9_])"
    root = r"((^|[^A-Za-z0-9_./-])(\./)?|^/work/proj/|^/home/dev/|^~/)"
    for line in (PATTERNS / "paths.txt").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        regex = line.replace("%B%", b).replace("%E%", e).replace("%ROOT%", root)
        for prefix in ("!", "force:", "path:"):
            if regex.startswith(prefix):
                regex = regex[len(prefix) :]
        yield line, regex


def test_every_non_bare_path_pattern_needs_a_dot_or_a_slash():
    """sg_path_hit matches a word without a dot, slash or backslash only against the lines of paths.txt that contain
    neither \\. nor / (plus no allowed or force line). That is sound only if every other line cannot match such a
    word: checked here on each regex's syntax tree."""
    bare, unsound = [], []
    for line, regex in _expanded_lines():
        textually_bare = "\\." not in line and "/" not in line and not line.startswith(("!", "force:"))
        if textually_bare:
            bare.append(line)
            continue
        if not _needs(sre_parse.parse(regex)):
            unsound.append(line)
    assert unsound == [], "these lines can match a word with no dot or slash; they must not be skipped"
    assert bare, "the bare set is unexpectedly empty"


def test_fast_path_agrees_with_the_full_match():
    words = ["status", "test", "--short", "id_rsa", "ID_ED25519_work", "_netrc", "netrc", "secrets", "env", "token"]
    script = r"""
set -euo pipefail
set -f
. "$1/hooks/lib/common.sh"
SG_CWD=/work/proj
sg_load_paths
shift
for w in "$@"; do
  SG_PATH_FAST=1; a=0; sg_path_hit "$w" path && a=1
  SG_PATH_FAST=0; b=0; sg_path_hit "$w" path && b=1
  printf '%s %s %s\n' "$w" "$a" "$b"
done
"""
    proc = subprocess.run([BASH, "-c", script, "x", str(ROOT), *words], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    for line in proc.stdout.splitlines():
        word, fast, full = line.split()
        assert fast == full, word


# ------------------------------------------------------------------ dump and printer prefixes


def _literal_prefix(regex: str) -> str:
    """The text every match of REGEX starts with: ^ then plain characters, none of them optional."""
    try:
        from re._constants import AT, AT_BEGINNING  # type: ignore[import-not-found]
    except ImportError:
        from sre_constants import AT, AT_BEGINNING
    items = list(sre_parse.parse(regex))
    if not items or items[0] != (AT, AT_BEGINNING):
        return ""
    out = ""
    for op, av in items[1:]:
        if op is not LITERAL:
            break
        out += chr(av)
    return out


def test_command_prefixes_are_literal_prefixes_of_every_match():
    """sg_cmd_match tries the full dump or printer alternation only when the command starts with one of RE_*_PFX;
    every regex with a prefix must really start with it (checked on the syntax tree), the rest are in RE_*_REST."""
    values = load(True)
    for kind in ("DUMP", "PRINTER"):
        prefixes = values[f"RE_{kind}_PFX"].split("\n")
        rest = values[f"RE_{kind}_REST"]
        lines = [
            line.split("\t", 1)[1]
            for line in (PATTERNS / "env-dump.txt").read_text(encoding="utf-8").splitlines()
            if line.startswith(kind.lower() + "\t")
        ]
        for regex in lines:
            proven = _literal_prefix(regex)
            if regex in rest:
                continue
            assert any(proven.startswith(p) and p for p in prefixes), regex
        # and no listed prefix is longer than what its regex proves
        for regex in lines:
            if regex not in rest:
                assert _literal_prefix(regex), regex


# ------------------------------------------------------------------ Grep-tool type table


def _rg():
    if shutil.which("rg"):
        return [shutil.which("rg")]
    versions = Path.home() / ".local" / "share" / "claude" / "versions"
    if versions.is_dir():
        bins = sorted(p for p in versions.iterdir() if p.is_file() and os.access(p, os.X_OK))
        if bins:
            return [BASH, "-c", 'exec -a rg "$0" "$@"', str(bins[-1])]
    return None


def test_grep_type_table_covers_ripgrep_types():
    text = (HOOKS / "pre-tool-use.sh").read_text(encoding="utf-8")
    table = {}
    for names, globs in re.findall(r"^  ([a-z|  ]+)\) SW_TYPE_GLOBS='([^']*)' ;;$", text, re.M):
        for name in names.split("|"):
            table[name.strip()] = set(globs.split())
    assert {"ts", "py", "json", "yaml", "sh", "tf"} <= set(table)
    rg = _rg()
    if rg is None:
        pytest.skip("no ripgrep available")
    proc = subprocess.run(rg + ["--type-list"], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    theirs = {}
    for line in proc.stdout.splitlines():
        name, _, globs = line.partition(":")
        theirs[name] = {g.strip() for g in globs.split(",") if g.strip()}
    for name, globs in table.items():
        assert name in theirs, name
        assert theirs[name] <= globs, (name, sorted(theirs[name] - globs))
