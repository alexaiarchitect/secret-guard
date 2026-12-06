"""Needle test for the upstream sync of 2026-12-05 (Claude Code 2.1.337, secret-guard 0.2.0).

Pins the facts this sync established, so a later edit cannot quietly undo them (docs/improvement-loop.md, step 4):
the safe-mode wording, the repository-settings checks, the /proc deny rule, the opt-in read block, the new guide page,
and the ledger entries behind them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def flat(rel: str) -> str:
    """The file with every run of whitespace collapsed, so a needle does not depend on line wrapping."""
    return re.sub(r"\s+", " ", read(rel))


def test_safe_mode_is_no_longer_said_to_unload_force_enabled_plugins():
    for rel in ("docs/limits.md", "dev/limits_preamble.md", "README.md", "SECURITY.md", "docs/deploy-organization.md"):
        text = read(rel)
        assert "managed plugins included" not in text, rel
        assert "managed ones included" not in text, rel
    assert "force-enabled in managed `enabledPlugins` | the documentation says its hooks stay on" in flat(
        "docs/limits.md"
    )


def test_the_ledger_holds_the_new_entries_and_quotes():
    ledger = read("docs/verified.md")
    for entry in ("N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8", "N9", "N10"):
        assert re.search(rf"^### {entry}\. ", ledger, re.M), entry
    flat_ledger = flat("docs/verified.md")
    assert "hooks in force-enabled plugins, in v2.1.326 or later" in flat_ledger
    assert "even in a folder you've never trusted" in flat_ledger
    assert "captures the original output before the hook runs" in flat_ledger


def test_audit_carries_the_new_checks():
    checks = read("skills/audit/references/checks.md")
    for row in (
        "| SG014 | info |",
        "| SG305 | info |",
        "| SG407 | info |",
        "| SG408 | medium |",
        "| SG409 | medium |",
        "| SG410 | info |",
    ):
        assert row in checks, row


def test_templates_carry_the_proc_rule_and_the_managed_read_block():
    managed = json.loads(read("templates/managed-settings.json"))
    assert "Read(//proc/**/environ)" in managed["permissions"]["deny"]
    # 0.3.0: the key left the managed template; it is an optional lock documented in templates/README.md
    assert "blockReadsOutsideWorkingDirectories" not in managed["permissions"]
    assert "Read(//proc/**/environ)" in json.loads(read("templates/project-settings.json"))["permissions"]["deny"]
    readme = read("templates/README.md")
    for key in (
        "strictKnownMarketplaces",
        "disableSideloadFlags",
        "strictPluginOnlyCustomization",
        "blockReadsOutsideWorkingDirectories",
    ):
        assert key in readme and key not in read("templates/managed-settings.json"), key


def test_hook_pattern_covers_per_thread_proc_paths():
    assert "/proc/[^/]+/(task/[^/]+/)?environ" in read("hooks/patterns/paths.txt")


def test_guide_links_the_untrusted_repos_page():
    assert "references/untrusted-repos.md" in read("skills/guide/SKILL.md")
    page = flat("skills/guide/references/untrusted-repos.md")
    for needle in ("--setting-sources user", "Rule of Two", "2.1.179", "2.1.260", "A clean scan is not a verdict"):
        assert needle in page, needle


def test_sources_watch_the_new_pages():
    names = {s["name"] for s in json.loads(read("dev/sources.json"))["sources"]}
    assert {"docs-debug-your-config", "docs-headless", "docs-security", "claude-code-security-advisories"} <= names
