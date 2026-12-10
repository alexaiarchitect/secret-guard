"""The improvement-loop tools in dev/ work offline and their data files are well formed.

`check_sources.py --offline` validates `dev/sources.json` without the network; the
source list is https-only with a name, tier and type per entry, and every
`docs/verified.md` entry it points at exists; normalisation keeps cosmetic edits from
counting as changes. `measure.py --check` passes against the committed baseline (with
a generous latency allowance, since test machines differ). `gen_limits.py --check`
passes and refuses an unclassified gap. The sources-watch workflow keeps the
hardening rules it was written with.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEV = ROOT / "dev"
WORKFLOW = ROOT / ".github" / "workflows" / "sources-watch.yml"


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"dev_{name}", DEV / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    return module


def run(*args, timeout=120):
    return subprocess.run([sys.executable, "-B", *map(str, args)], capture_output=True, text=True, timeout=timeout)


# -- check_sources ----------------------------------------------------------------------


def test_check_sources_offline_needs_no_network():
    proc = run(DEV / "check_sources.py", "--offline")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "nothing fetched" in proc.stdout


def test_sources_json_is_well_formed():
    data = json.loads((DEV / "sources.json").read_text(encoding="utf-8"))
    sources = data["sources"]
    names = [s["name"] for s in sources]
    assert len(names) == len(set(names))
    for source in sources:
        assert {"url", "tier", "name", "type"} <= set(source), source
        assert source["url"].startswith("https://"), source["url"]
        assert source["tier"] in (1, 2, 3)
        assert source["type"] in ("docs-page", "html-page", "feed", "changelog")
    load("check_sources").load_sources()  # the tool's own validation agrees


def test_sources_cover_what_the_plugin_depends_on():
    urls = " ".join(s["url"] for s in json.loads((DEV / "sources.json").read_text(encoding="utf-8"))["sources"])
    for page in (
        "hooks",
        "permissions",
        "sandboxing",
        "settings-reference",
        "managed-settings",
        "server-managed-settings",
        "plugins/manifest-reference",
        "plugins/components",
        "plugins/org",
        "plugin-evals",
        "env-vars",
        "changelog",
    ):
        assert f"code.claude.com/docs/en/{page}" in urls, page
    scanners = ("cisco-ai-defense/skill-scanner", "NVIDIA/SkillSpector", "gitleaks/gitleaks", "betterleaks/betterleaks")
    for repo in scanners:
        assert f"github.com/{repo}/releases" in urls, repo
    assert "agentic-skills-top-10" in urls


def test_verified_entries_named_by_sources_exist():
    ledger = (ROOT / "docs" / "verified.md").read_text(encoding="utf-8")
    entries = set(re.findall(r"^#{3,4} ([A-Z]\d+[a-z]?)\. ", ledger, re.M))
    for source in json.loads((DEV / "sources.json").read_text(encoding="utf-8"))["sources"]:
        for entry in source.get("verified", []):
            assert entry in entries, f"{source['name']}: no docs/verified.md entry {entry}"


def test_sources_json_validation_rejects_bad_entries(tmp_path):
    tool = load("check_sources")
    bad = tmp_path / "sources.json"
    for entry, message in (
        ({"name": "x", "tier": 1, "type": "feed", "url": "http://example.com/feed"}, "https"),
        ({"name": "x", "tier": 4, "type": "feed", "url": "https://example.com/feed"}, "tier"),
        ({"tier": 1, "type": "feed", "url": "https://example.com/feed"}, "name"),
        ({"name": "x", "tier": 1, "type": "rss", "url": "https://example.com/feed"}, "type"),
    ):
        bad.write_text(json.dumps({"sources": [entry]}), encoding="utf-8")
        with pytest.raises(ValueError, match=message):
            tool.load_sources(bad)


def test_lock_names_known_sources():
    lock_path = DEV / "sources.lock.json"
    if not lock_path.is_file():
        pytest.skip("no lock yet")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    names = {s["name"] for s in json.loads((DEV / "sources.json").read_text(encoding="utf-8"))["sources"]}
    assert set(lock["observed"]) <= names


def test_user_agent_is_generic():
    agent = load("check_sources").USER_AGENT
    for detail in ("secret-guard", "alexaiarchitect", "@", "http"):
        assert detail not in agent.lower(), agent


def test_cosmetic_changes_do_not_move_the_hash():
    tool = load("check_sources")
    page = (
        "# Hooks\n\nA hook **blocks** the call.\n\n## Exit codes\n\nExit `2` blocks.\n\n```json theme={null}\n{}\n```\n"
    )
    reflowed = "# Hooks\n\nA hook  blocks\nthe call.\n\n\n## Exit codes\nExit 2 blocks.\n\n```json\n{}\n```\n"
    reworded = page.replace("Exit `2` blocks.", "Exit `1` blocks.")
    assert tool.markdown_sections(page) == tool.markdown_sections(reflowed)
    assert tool.digest(tool.normalise_markdown(page)) != tool.digest(tool.normalise_markdown(reworded))
    before, after = tool.markdown_sections(page), tool.markdown_sections(reworded)
    assert before["# Hooks"] == after["# Hooks"]
    assert before["## Exit codes"] != after["## Exit codes"]
    assert tool.normalise_markdown("a  **b**\n\n`c`") == tool.normalise_markdown("a **b**\n`c`  ")
    assert tool.normalise_html("<p>a <b>b</b></p><script>x()</script>") == tool.normalise_html("<div>a  b</div>")


def test_changelog_parsing():
    tool = load("check_sources")
    text = "# Claude Code changelog\n\n**2.1.333**\n\n* Added a hook field\n* Fixed a typo\n\n**2.1.332**\n\n* Older\n"
    entries = tool.changelog_entries(text)
    assert [v for v, _ in entries] == ["2.1.333", "2.1.332"]
    source = {"name": "claude-code-changelog", "type": "changelog"}
    new = {"newest": "2.1.333", "sha256": "x", "_entries": entries}
    lines = tool.compare(source, {"newest": "2.1.332", "sha256": "y"}, new)
    assert lines[0] == "newest version: 2.1.332 -> 2.1.333"
    assert any("Added a hook field" in line for line in lines)
    assert not any("Fixed a typo" in line for line in lines)


# -- measure --------------------------------------------------------------------------------


def test_metrics_baseline_is_well_formed():
    metrics = json.loads((DEV / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["schema"] == "secret-guard.metrics/1"
    assert metrics["must_block"]["count"] > 0 and 0 <= metrics["must_block"]["block_rate"] <= 1
    assert metrics["must_pass"]["count"] > 0 and 0 <= metrics["must_pass"]["false_positive_rate"] <= 1
    assert metrics["known_gaps"]["count"] >= 0
    assert metrics["latency_ms"]["p95"] > 0
    assert set(metrics["latency_cases"]) == {
        "bash_project",
        "grep_sweep",
        "post_bash",
        "post_read",
        "prompt_at",
        "bash_taint",
        "post_big",
    }
    assert all(case["p95"] > 0 for case in metrics["latency_cases"].values())
    for key in ("parser", "bash", "date", "platform"):
        assert metrics[key]


def test_measure_check_passes_against_the_committed_baseline():
    # This test guards the block and false-positive rates. Latency on a loaded
    # machine or a shared runner varies widely, so the factor here is loose; the
    # tight latency comparison is the manual `measure.py --check` in the loop.
    proc = run(DEV / "measure.py", "--check", "--runs", "10", "--latency-factor", "100", timeout=900)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_measure_flags_regressions():
    tool = load("measure")
    base = {
        "must_block": {"block_rate": 1.0},
        "must_pass": {"false_positive_rate": 0.0},
        "known_gaps": {"count": 25},
        "latency_ms": {"p95": 20.0},
    }
    same = json.loads(json.dumps(base))
    assert tool.regressions(base, same, 2.0) == []
    worse = json.loads(json.dumps(base))
    worse["must_block"]["block_rate"] = 0.99
    worse["must_pass"]["false_positive_rate"] = 0.01
    worse["known_gaps"]["count"] = 26
    worse["latency_ms"]["p95"] = 41.0
    assert len(tool.regressions(base, worse, 2.0)) == 3
    assert tool.notices(base, same) == []
    assert len(tool.notices(base, worse)) == 1  # more known gaps is a notice, not a failure
    # realistic cases: compared when the baseline has them
    base["latency_cases"] = {"grep_sweep": {"p95": 30.0}}
    slow = json.loads(json.dumps(base))
    slow["latency_cases"]["grep_sweep"]["p95"] = 61.0
    assert len(tool.regressions(base, slow, 2.0)) == 1
    assert tool.regressions(base, json.loads(json.dumps(base)), 2.0) == []


# -- gen_limits ----------------------------------------------------------------------------------


def test_gen_limits_check_passes():
    proc = run(DEV / "gen_limits.py", "--check")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_gen_limits_refuses_an_unclassified_gap():
    tool = load("gen_limits")
    rows = tool.read_gaps() + [{"id": "gap_new", "event": "PreToolUse", "tool": "Bash", "input": "{}", "note": ""}]
    with pytest.raises(KeyError, match="gap_new"):
        tool.render(rows)


def test_every_gap_names_a_covering_control():
    tool = load("gen_limits")
    for gap, (group, control, how) in tool.CLASSIFICATION.items():
        assert control in ("sandbox", "deny rule", "nothing"), gap
        assert group in {key for key, _, _ in tool.GROUPS}, gap
        assert how, gap


# -- the sources-watch workflow ---------------------------------------------------------------------


def test_sources_watch_workflow_is_hardened():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert re.search(r"^permissions: \{\}$", text, re.M)
    assert "schedule:" in text and "workflow_dispatch:" in text
    assert "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1" in text
    assert "persist-credentials: false" in text
    assert "timeout-minutes:" in text
    assert "secrets." not in text, "only the built-in GITHUB_TOKEN may be used"
    for match in re.finditer(r"^(\s*)run: \|\n((?:\1\s+.*\n|\s*\n)*)", text, re.M):
        assert "${{" not in match.group(2), "no expressions inside run: blocks; pass them through env:"
