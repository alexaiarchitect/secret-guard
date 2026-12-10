"""Needle test for the upstream sync of 2026-12-06 (Claude Code 2.1.340, secret-guard 0.3.0).

Pins the facts this sync established, so a later edit cannot quietly undo them (docs/improvement-loop.md, step 4):
the re-quoted fail-open rule and the UserPromptSubmit exception, auto mode and `updatedInput`, the 2.1.339 and 2.1.340
plugin and organisation changes, connector file transfers, server-managed secret history, the sandbox symlink fix,
the optional managed read block, and the version. Local files only, no network.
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


def test_p2_carries_the_current_wording_and_keeps_the_old_one():
    ledger = flat("docs/verified.md")
    assert "such as failing to start or printing invalid JSON. The action proceeds unless the hook is one" in ledger
    assert "look for a `<hook name> hook failed` notice" in ledger
    # the old wording is kept as "Was"
    assert "The action goes ahead, except for hooks whose failure blocks the action" in ledger


def test_the_ledger_holds_the_new_entries_and_quotes():
    ledger = read("docs/verified.md")
    for entry in ("N11", "N12", "N13", "N14", "N15", "N16", "N17", "N18", "N19"):
        assert re.search(rf"^### {entry}\. ", ledger, re.M), entry
    flat_ledger = flat("docs/verified.md")
    for needle in (
        "Claude Code can deny the changed call. The server reviewed the input Claude wrote",
        "Fixed auto mode refusing many actions that one of your hooks had changed",
        "Fixed some plugins being turned off by an update (regression in 2.1.339)",
        "to install at user scope right away when you type it",
        "Changed open sessions to load newly installed plugins on their own",
        "`managed.require_loaded_settings`",
        "now reach you only with a new version or a reinstall",
        "ask first in default and accept edits modes",
        "every upload to Google Drive, Gmail, and Microsoft 365",
        "the secret stays in that configuration's earlier versions. Rotate it as well.",
        "The next server fetch restores the correct settings",
        "by its real location when the denied path passes through a symlink",
        "`No such file` or `can't open`",
    ):
        assert needle in flat_ledger, needle


def test_install_wording_and_the_2_1_340_note():
    for rel in ("README.md", "docs/deploy-individual.md"):
        text = flat(rel)
        assert "installs at user scope as soon as you type it" in text, rel
        assert "2.1.340 or later" in text and "claude plugin list" in text, rel
    assert "Use Claude Code 2.1.340 or later on every machine" in flat("docs/deploy-organization.md")


def test_organisation_guide_carries_the_2_1_340_items_and_no_self_healing_cache():
    text = flat("docs/deploy-organization.md")
    for needle in ("managed.require_loaded_settings", "Team or Enterprise login expires", "Rotate it as well."):
        assert needle in text, needle
    for rel in ("docs/deploy-organization.md", "docs/limits.md", "README.md", "SECURITY.md"):
        assert "next server fetch restores" not in read(rel).lower(), rel


def test_release_step_bumps_the_version_for_listing_edits():
    assert "even for a listing-only edit" in flat("docs/improvement-loop.md")


def test_incident_response_says_to_rotate_a_server_managed_secret():
    page = flat("skills/guide/references/incident-response.md")
    assert "server-managed settings" in page and "Rotate it as well." in page


def test_limits_page_carries_the_new_limits():
    page = flat("docs/limits.md")
    assert "A rewritten Grep call may be refused in auto mode." in page and "Not tested yet." not in page
    # the live results of 2026-12-09 replace the "not tested" wording
    assert "the rewrite was applied and the search ran" in page
    assert "a `Read(./.env)` deny rule also denied a Read of `./.ENV`" in page
    assert "git ignores still counts for `rg`" in page

    assert "Files sent to a connector are not known to be checked." in page
    assert "since Claude Code 2.1.299" in page
    assert "Denied paths that pass through a symlink" not in page
    assert "a plugin's UserPromptSubmit hook that fails this way" in page
    assert "Since Claude Code 2.1.339, an edit to a plugin loaded from a local marketplace folder asks first" in page


def test_the_ledger_holds_the_live_results():
    ledger = flat("docs/verified.md")
    assert "### N20. A `Read(./.env)` deny rule covered a file stored as `.ENV` on macOS" in ledger
    assert "### N21. The Grep rewrite was applied in auto mode" in ledger
    assert "File is in a directory that is denied by your permission settings." in ledger


def test_guide_warns_about_connector_transfers():
    page = flat("skills/guide/references/mcp-config.md")
    assert "## Sending files to a connector" in read("skills/guide/references/mcp-config.md")
    assert "Do not send files to a connector from a project that holds" in page


def test_sources_watch_the_mcp_page_for_the_new_entries():
    sources = {s["name"]: s for s in json.loads(read("dev/sources.json"))["sources"]}
    assert sources["docs-mcp"]["url"] == "https://code.claude.com/docs/en/mcp.md"
    assert "N17" in sources["docs-mcp"]["verified"]
    assert "N18" in sources["docs-server-managed-settings"]["verified"]
    assert {"N11", "N13", "N14", "N15", "N16", "N19"} <= set(sources["claude-code-changelog"]["verified"])


def test_managed_read_block_is_optional():
    managed = json.loads(read("templates/managed-settings.json"))
    assert "blockReadsOutsideWorkingDirectories" not in managed["permissions"]
    assert "`permissions.blockReadsOutsideWorkingDirectories: true`" in read("templates/README.md")


def test_version_is_0_3_0_or_later():
    version = json.loads(read(".claude-plugin/plugin.json"))["version"]
    assert tuple(int(x) for x in version.split(".")) >= (0, 3, 0)
    assert re.search(r'^version = "' + re.escape(version) + '"$', read("pyproject.toml"), re.M)


def test_claude_code_2_1_341_follow_up():
    """Checked 2026-12-10 against Claude Code 2.1.341: customHeadersHelper, hidden saved logins, managed rules, settings
    edits and auto mode on Sonnet and Haiku 5.5."""
    ledger = read("docs/verified.md")
    for entry in ("N22", "N23", "N24", "N25", "N26"):
        assert re.search(rf"^### {entry}\. ", ledger, re.M), entry
    flat_ledger = flat("docs/verified.md")
    for needle in (
        "Added `customHeadersHelper`, a setting for a command that adds HTTP headers to model requests",
        "Changed sandboxed commands to no longer read saved SSH, cloud and similar logins by default",
        "hiding saved logins is paused in Desktop, except with telemetry off",
        'without `parentSettingsBehavior: "merge"`, any setting there turns the sandbox off',
        "Fixed MDM and `managed-settings.json` rules, except `cleanupPeriodDays`, being ignored",
        "Fixed Claude Code sometimes undoing another program's edit to `settings.json`",
        "Fixed auto mode denying some actions on models such as Sonnet 5.5 and Haiku 5.5",
    ):
        assert needle in flat_ledger, needle
    checks = read("skills/audit/references/checks.md")
    assert "| SG211 | low |" in checks and "`customHeadersHelper`" in checks
    assert "customHeadersHelper" in read("skills/audit/scripts/audit.py")
    assert "`customHeadersHelper`" in flat("skills/guide/references/untrusted-repos.md")
    org = flat("docs/deploy-organization.md")
    assert "Claude Code 2.1.341 changes for organisations." in org and "require 2.1.341 or later" in org
    assert "sandbox.credentials.preset" in flat("docs/limits.md") and "SG211" in flat("README.md")
    for rel in ("templates/managed-settings.json", "templates/project-settings.json"):
        assert '"preset"' not in read(rel), rel
    # 0.4.0 sets the built-in list explicitly in user settings, never "none"
    assert '"preset": "standard"' in read("templates/user-settings.json")
    assert '"none"' not in read("templates/user-settings.json")


def test_docs_re_matched_on_2026_12_10():
    """The live pages of 2026-12-10: the sandbox now has a built-in credential list (B12 re-quoted), and force-enabled
    plugin hooks can be edited from the user's plugin copy (N27)."""
    ledger = flat("docs/verified.md")
    assert "the sandbox hides these credential locations from sandboxed commands by default" in ledger
    assert '**Was (2026-12-05):** "There is no built-in credential deny list' in ledger
    assert re.search(r"^### N27\. ", read("docs/verified.md"), re.M)
    assert "developers can edit its hooks when Claude Code runs it from a copy" in ledger
    for rel in ("templates/README.md", "skills/audit/scripts/audit.py"):
        assert "There is no built-in credential list" not in read(rel) and "there is no built-in list" not in read(rel)
    assert "Hooks a developer cannot edit." in flat("docs/deploy-organization.md")
