"""Conventions that hold across the whole plugin, ported from claude-agent-sdk-skills.

Every skill routes on a description that says when to use it and when not to,
stays short enough to load, ends with a completion checklist, and runs only
scripts that exist, speak `--help` and `--json`, and find the shared library the
same way. The Python code is standard-library only and runs on Python 3.9.
Every reference cites its sources. Versions agree, there is no `bin/`, and
nothing that ships is gitignored.

The checks cover whatever skills exist when the test runs; `EXPECTED_SKILLS`
is exactly the v0.1.0 set.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = PLUGIN_ROOT / "skills"
SKILLS = sorted(p for p in SKILLS_DIR.iterdir() if p.is_dir()) if SKILLS_DIR.is_dir() else []
SKILL_FILES = [p / "SKILL.md" for p in SKILLS]
REFERENCES = sorted(SKILLS_DIR.rglob("references/*.md")) if SKILLS_DIR.is_dir() else []
SCRIPTS = sorted(p for p in SKILLS_DIR.rglob("scripts/*.py") if not p.name.startswith("_"))
LIB_MODULES = sorted((PLUGIN_ROOT / "lib" / "secret_guard").glob("*.py"))
PYTHON_FILES = SCRIPTS + LIB_MODULES

EXPECTED_SKILLS = {"audit", "setup", "guide"}
#: Every skill may read and must be able to ask; only skills that ship scripts get a Bash grant.
BASE_TOOLS = ["Read", "Grep", "Glob", "AskUserQuestion"]
SCRIPT_TOOL = "Bash(python3 *)"

#: The standard library as far as these files use it, for Python 3.9, which has
#: no `sys.stdlib_module_names`.
STDLIB_FALLBACK = {
    "__future__",
    "argparse",
    "ast",
    "copy",
    "dataclasses",
    "difflib",
    "fnmatch",
    "io",
    "json",
    "math",
    "os",
    "pathlib",
    "posixpath",
    "random",
    "re",
    "shlex",
    "shutil",
    "stat",
    "string",
    "subprocess",
    "sys",
    "tempfile",
    "textwrap",
    "time",
    "typing",
    "collections",
    "functools",
    "itertools",
    "hashlib",
    "tokenize",
}
FIRST_PARTY = {"secret_guard"}


def frontmatter(path: Path) -> dict:
    """Parse the YAML-ish frontmatter without a YAML dependency."""
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path}: no frontmatter"
    block = text.split("---\n", 2)[1]
    fields = {}
    key = None
    for line in block.splitlines():
        match = re.match(r"^([a-z-]+):\s*(.*)$", line)
        if match:
            key = match.group(1)
            fields[key] = match.group(2).strip()
        elif key and line.strip():
            fields[key] = (f"{fields[key]} {line.strip()}").strip()
    return fields


def skill_id(path: Path) -> str:
    return path.parent.name


# -- structure -------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(EXPECTED_SKILLS))
def test_the_expected_skills_are_present(name):
    assert (SKILLS_DIR / name / "SKILL.md").is_file()


def test_no_unexpected_skills():
    assert {p.name for p in SKILLS} == EXPECTED_SKILLS


def test_versions_agree():
    manifest = json.loads((PLUGIN_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    text = (PLUGIN_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    section = re.search(r"^\[project\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    version = re.search(r'^version\s*=\s*"([^"]*)"', section.group(1), re.M).group(1)
    assert manifest["version"] == version
    marketplace = json.loads((PLUGIN_ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    for entry in marketplace["plugins"]:
        if "version" in entry:
            assert entry["version"] == version


def test_no_bin_directory():
    """claude.ai and Cowork refuse to install a plugin with a top-level bin/."""
    assert not (PLUGIN_ROOT / "bin").exists()


# -- SKILL.md ----------------------------------------------------------------------


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_every_skill_has_a_name_matching_its_directory(skill):
    assert frontmatter(skill)["name"] == skill.parent.name


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_every_description_says_when_to_use_and_when_not_to(skill):
    text = skill.read_text(encoding="utf-8")
    assert re.search(r"^description: >-\s*$", text, re.M), "use a folded `description: >-` block"
    description = frontmatter(skill)["description"]
    assert len(description) > 200, "too short to route on"
    assert "Use when" in description
    assert "Don't use" in description, "a description needs to say what it is not for"
    assert len(description) <= 1024, f"{len(description)} characters after folding; the Agent Skills limit is 1024"


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_every_skill_declares_its_tools_and_arguments(skill):
    fields = frontmatter(skill)
    tools = [t.strip() for t in fields.get("allowed-tools", "").split(",") if t.strip()]
    assert "AskUserQuestion" in tools, "the confirm step needs it"
    assert set(BASE_TOOLS) <= set(tools)
    if (skill.parent / "scripts").is_dir() and any((skill.parent / "scripts").glob("*.py")):
        assert tools == BASE_TOOLS + [SCRIPT_TOOL], "a skill with scripts runs them with python3 and nothing else"
    else:
        assert not any(t.startswith("Bash") for t in tools), "a skill without scripts needs no Bash grant"
    assert fields.get("argument-hint"), "argument-hint is shown during autocomplete"


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_no_skill_forks_its_context(skill):
    """A forked context cannot ask the user anything, and every skill confirms before acting."""
    assert "context" not in frontmatter(skill)


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_skill_bodies_stay_short_enough_to_load(skill):
    lines = skill.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 200, f"{len(lines)} lines; move detail into references/"


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_every_skill_ends_with_a_completion_checklist(skill):
    headings = re.findall(r"^## (.+)$", skill.read_text(encoding="utf-8"), re.M)
    assert headings and headings[-1].strip() == "Completion checklist"


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_every_linked_reference_exists(skill):
    text = skill.read_text(encoding="utf-8")
    for link in re.findall(r"\]\((references/[^)]+)\)", text):
        assert (skill.parent / link).is_file(), f"{skill.parent.name}: dead link to {link}"


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_every_script_a_skill_names_exists(skill):
    text = skill.read_text(encoding="utf-8")
    for match in re.findall(r"(?:\$\{CLAUDE_SKILL_DIR\}/|`)(scripts/[a-z_]+\.py)", text):
        assert (skill.parent / match).is_file(), f"{skill.parent.name}: names a missing {match}"


CROSS_SKILL_SCRIPT = re.compile(r"\$\{CLAUDE_SKILL_DIR\}/\.\./([a-z-]+)/(scripts/[a-z_]+\.py)")


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_every_cross_skill_script_a_skill_names_exists(skill):
    text = skill.read_text(encoding="utf-8")
    for other, script in CROSS_SKILL_SCRIPT.findall(text):
        assert (skill.parent.parent / other / script).is_file(), f"names a missing {other}/{script}"


@pytest.mark.parametrize("skill", SKILL_FILES, ids=skill_id)
def test_skills_call_their_scripts_through_python3_and_the_skill_dir(skill):
    text = skill.read_text(encoding="utf-8")
    calls = re.findall(r"^\s*(\S+)\s+\$\{CLAUDE_SKILL_DIR\}/\S*scripts/\S+\.py", text, re.M)
    for interpreter in calls:
        assert interpreter == "python3"
    if (skill.parent / "scripts").is_dir():
        assert re.search(r"python3 \$\{CLAUDE_SKILL_DIR\}/scripts/[a-z_]+\.py", text)


BARE_SKILL_DIR = re.compile(r"(?<!\{CLAUDE_)\bSKILL_DIR\b")


@pytest.mark.parametrize("document", SKILL_FILES + REFERENCES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_no_bare_skill_dir_placeholder_survives(document):
    text = document.read_text(encoding="utf-8")
    offenders = [line.strip() for line in text.splitlines() if BARE_SKILL_DIR.search(line)]
    assert offenders == [], f"use ${{CLAUDE_SKILL_DIR}}: {offenders}"


# -- references ----------------------------------------------------------------------


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_every_reference_cites_its_sources(reference):
    text = reference.read_text(encoding="utf-8")
    assert "Sources:" in text, "add a Sources: footer"
    tail = text.rstrip().splitlines()
    footer_start = max(i for i, line in enumerate(tail) if "Sources:" in line)
    assert len(tail) - footer_start <= 8, "the Sources: footer must close the file"
    assert text.rstrip().endswith((".", ")", "`")), "the footer looks truncated"


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_references_are_substantial_but_not_sprawling(reference):
    lines = reference.read_text(encoding="utf-8").splitlines()
    assert 25 <= len(lines) <= 250, f"{len(lines)} lines"


@pytest.mark.parametrize("reference", REFERENCES, ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_references_cite_the_current_docs_host(reference):
    text = reference.read_text(encoding="utf-8")
    assert "docs.anthropic.com" not in text
    assert "docs.claude.com/en/docs/claude-code" not in text


# -- scripts -----------------------------------------------------------------------------


def _help(script: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(script), "--help"], capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_every_script_has_help_and_a_docstring(script):
    result = _help(script)
    assert result.returncode == 0, result.stderr
    assert len(result.stdout) > 200, "the help text should explain why, not just how"


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_every_script_speaks_json(script):
    assert "--json" in _help(script).stdout


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_every_script_finds_the_shared_library_the_same_way(script):
    text = script.read_text(encoding="utf-8")
    assert 'parents[3] / "lib"' in text, "scripts locate lib relative to their own path"
    assert "sys.dont_write_bytecode = True" in text


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: f"{p.parent.parent.name}/{p.name}")
def test_every_script_documents_its_exit_codes(script):
    assert "Exit codes" in ast.get_docstring(ast.parse(script.read_text(encoding="utf-8")))


# -- Python code: stdlib only, 3.9 compatible -------------------------------------------------


def _stdlib() -> set:
    names = getattr(sys, "stdlib_module_names", None)
    return set(names) if names else STDLIB_FALLBACK


def _imports(tree: ast.AST) -> set:
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
    return found


@pytest.mark.parametrize("path", PYTHON_FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_python_is_standard_library_only(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    foreign = _imports(tree) - _stdlib() - FIRST_PARTY
    assert foreign == set(), f"{path.name} imports {sorted(foreign)}"


@pytest.mark.parametrize("path", PYTHON_FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_python_explains_itself_and_targets_3_9(path):
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    assert ast.get_docstring(tree), f"{path.name} has no module docstring"
    assert "from __future__ import annotations" in source
    for node in ast.walk(tree):
        assert type(node).__name__ not in ("Match", "TypeAlias"), "match/type statements need Python 3.10+"
    for banned in ("tomllib", "import tomli"):
        assert banned not in source


@pytest.mark.parametrize("path", PYTHON_FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_python_makes_no_network_calls(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    banned = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "telnetlib", "ssl"}
    assert not (_imports(tree) & banned), "secret-guard sends nothing anywhere"


@pytest.mark.parametrize("path", PYTHON_FILES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_python_runs_no_unexpected_subprocess(path):
    """Only `git ls-files` and the plugin's hook self-test may be started."""
    source = path.read_text(encoding="utf-8")
    for match in re.finditer(r"subprocess\.(\w+)\(\s*\[([^\]]*)\]", source):
        argv = match.group(2)
        assert '"git"' in argv and "ls-files" in argv or '"/bin/bash"' in argv and "SELFTEST" in argv, argv
    for call in ("os.system", "os.popen", "shell=True"):
        assert call not in source


# -- packaging ------------------------------------------------------------------------------


def test_no_shipped_file_is_gitignored():
    if not shutil.which("git") or not (PLUGIN_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    shipped = sorted(
        str(p.relative_to(PLUGIN_ROOT))
        for pattern in ("skills/**/*", "lib/**/*", "templates/**/*", "hooks/**/*", ".claude-plugin/**/*")
        for p in PLUGIN_ROOT.glob(pattern)
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
    )
    assert shipped
    proc = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "check-ignore", "--no-index", *shipped],
        cwd=str(PLUGIN_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.stdout.strip() == "", f"ignored shipped files:\n{proc.stdout}"
