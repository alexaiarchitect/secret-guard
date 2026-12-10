"""The user-facing documentation matches the code.

`docs/limits.md` is generated from the known-gaps table and must not be stale; every
relative link in the README, the docs and the guide skill resolves; every audit id
(SGnnn) the documentation mentions exists in the audit's check list; and no document
contains a credential-shaped string (the same shapes the audit and the hooks use).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from secret_guard import shapes  # noqa: E402

DOCS = sorted((ROOT / "docs").glob("*.md"))
GUIDE = sorted((ROOT / "skills" / "guide").rglob("*.md"))
USER_DOCS = [ROOT / "README.md", *DOCS, *GUIDE]
SCANNED = USER_DOCS + [
    ROOT / "CHANGELOG.md",
    ROOT / "THIRD_PARTY_NOTICES.md",
    ROOT / "dev" / "limits_preamble.md",
    ROOT / "dev" / "sources.json",
]
CHECKS = ROOT / "skills" / "audit" / "references" / "checks.md"
HOOK_SHAPES = ROOT / "hooks" / "patterns" / "credential-shapes.txt"

LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


def slug(heading: str) -> str:
    """GitHub's heading anchor: lower case, punctuation dropped, spaces to dashes."""
    text = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return text.replace(" ", "-")


def anchors(path: Path) -> set:
    found = set()
    fence = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            fence = not fence
        elif not fence and re.match(r"^#{1,6} ", line):
            found.add(slug(line.lstrip("#")))
    return found


def links(path: Path) -> list:
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"```.*?```", "", text, flags=re.S)  # code blocks hold examples, not links
    return LINK.findall(text)


# -- generated limits page -----------------------------------------------------------


def test_limits_page_is_generated_and_current():
    proc = subprocess.run(
        [sys.executable, "-B", str(ROOT / "dev" / "gen_limits.py"), "--check"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_limits_page_lists_every_known_gap():
    text = (ROOT / "docs" / "limits.md").read_text(encoding="utf-8")
    table = (ROOT / "tests" / "hook_cases" / "known_gaps.tsv").read_text(encoding="utf-8")
    ids = [line.split("\t")[0] for line in table.splitlines() if line.startswith("gap_")]
    assert ids
    for gap in ids:
        assert f"`{gap}`" in text, gap


# -- links ---------------------------------------------------------------------------


@pytest.mark.parametrize("document", USER_DOCS, ids=rel)
def test_relative_links_resolve(document):
    broken = []
    for target in links(document):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target):  # https:, mailto:
            continue
        path, _, anchor = target.partition("#")
        dest = (document.parent / path).resolve() if path else document
        if not dest.exists():
            broken.append(target)
        elif anchor and dest.suffix == ".md" and anchor not in anchors(dest):
            broken.append(target)
    assert broken == [], f"{rel(document)}: broken links {broken}"


def test_readme_links_the_three_deploy_guides_and_limits():
    targets = set(links(ROOT / "README.md"))
    for name in ("deploy-individual.md", "deploy-team.md", "deploy-organization.md", "limits.md"):
        assert f"docs/{name}" in targets, name


def test_readme_keeps_the_install_commands():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "/plugin marketplace add alexaiarchitect/secret-guard" in text
    assert "/plugin install secret-guard@alexaiarchitect-secret-guard" in text


# -- audit ids -------------------------------------------------------------------------


def known_check_ids() -> set:
    return set(re.findall(r"^\| (SG\d{3}) \|", CHECKS.read_text(encoding="utf-8"), re.M))


def test_the_check_list_parses():
    assert len(known_check_ids()) > 30


@pytest.mark.parametrize("document", USER_DOCS, ids=rel)
def test_every_audit_id_mentioned_exists(document):
    known = known_check_ids()
    text = document.read_text(encoding="utf-8")
    mentioned = set(re.findall(r"\bSG\d{3}\b", text))
    for low, high in re.findall(r"\bSG(\d{3}) to SG(\d{3})\b", text):
        assert int(low) < int(high), f"backwards range SG{low} to SG{high}"
    assert mentioned - known == set(), f"{rel(document)} mentions unknown ids {sorted(mentioned - known)}"


# -- no credential-shaped strings -----------------------------------------------------------


def hook_shapes() -> list:
    out = []
    for line in HOOK_SHAPES.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            columns = line.split("\t")
            # the detection column; shapes with a keep column (redact:assignment, redact:bearer) match prose such as
            # "token: ..." and apply to shell and Grep output only, so documentation is not held to them
            if len(columns) >= 4:
                continue
            out.append((columns[0], re.compile(columns[1])))
    return out


@pytest.mark.parametrize("document", SCANNED, ids=rel)
def test_no_credential_shaped_strings(document):
    text = document.read_text(encoding="utf-8")
    hits = []
    for number, line in enumerate(text.splitlines(), start=1):
        if shapes.KNOWN_SHAPES.search(line):
            hits.append(f"line {number}: audit shape")
        for name, regex in hook_shapes():
            if regex.search(line):
                hits.append(f"line {number}: {name}")
    assert hits == [], f"{rel(document)}: {hits} (use a placeholder or a variable NAME)"


# -- the guide never tells Claude to reveal a value ----------------------------------------------


def test_guide_never_suggests_printing_a_secret():
    """No guide command prints a stored secret or the environment, except in text that says not to."""
    risky = re.compile(r"^\s*(printenv|env\s*$|echo \$[A-Z_]*(TOKEN|KEY|SECRET)|cat \.env)", re.M)
    for document in GUIDE:
        for block in re.findall(r"```[a-z]*\n(.*?)```", document.read_text(encoding="utf-8"), flags=re.S):
            assert not risky.search(block), f"{rel(document)}: {block!r}"
