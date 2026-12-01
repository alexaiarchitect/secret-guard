#!/usr/bin/env python3
"""Measure the hooks and compare with the committed baseline in dev/metrics.json.

Development tool, not shipped with the plugin. It runs the hook case tables through
`tests/run_hook_cases.sh` (the same runner the tests use) and times the PreToolUse
hook, then records:

  must_block   rows in tests/hook_cases/must_block.tsv, how many were blocked, block rate
  must_pass    rows in tests/hook_cases/must_pass.tsv, how many were wrongly blocked,
               false-positive rate
  known_gaps   rows in tests/hook_cases/known_gaps.tsv (bypasses text matching cannot close)
  latency_ms   mean and p95 wall time of one PreToolUse invocation for a Bash command,
               over N runs (after 3 warm-up runs), started the way Claude Code starts it
  parser, bash, platform, date

    python3 dev/measure.py [--runs N] [--bash PATH] [--check] [--latency-factor F] [--json]

Without --check it writes dev/metrics.json. With --check it writes nothing and fails
on a regression against the committed file: block rate down, false-positive rate up,
or p95 latency above F times the committed p95 (default 2.0). More rows in must_block
or must_pass is progress, not a regression. A change in the number of known gaps is
printed as a NOTICE, not a failure: new rows usually document a bypass that always
existed, but a row moved out of must_block.tsv also shows up there, so read it.
Latency depends on the machine, so compare on the machine that wrote the baseline,
or raise F.

Exit codes: 0 measured (or no regression), 1 regression found, 2 the runner or a hook
could not be run.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tests" / "run_hook_cases.sh"
HOOK = ROOT / "hooks" / "pre-tool-use.sh"
METRICS = Path(__file__).resolve().parent / "metrics.json"
SCHEMA = "secret-guard.metrics/1"
LATENCY_COMMAND = "npm test && git status --short"
WARMUP = 3
SUMMARY = re.compile(r"hook cases: (\d+)/(\d+) passed")


def run_table(table: str, bash: str) -> tuple:
    """(passed, total, failing lines) for one case table."""
    proc = subprocess.run(
        [bash, str(RUNNER), "--table", table, "--bash", bash],
        cwd=str(ROOT),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=900,
    )
    match = SUMMARY.search(proc.stdout)
    if not match:
        raise RuntimeError(f"run_hook_cases.sh --table {table} printed no summary (exit {proc.returncode})")
    fails = [line.strip() for line in proc.stdout.splitlines() if line.startswith("  ")]
    return int(match.group(1)), int(match.group(2)), fails


def parser_used() -> str:
    """The parser the hooks pick on this PATH: jq first, then python3 (see hooks/lib/common.sh)."""
    if shutil.which("jq"):
        return "jq"
    if shutil.which("python3"):
        return "python3"
    return "none"


def bash_version(bash: str) -> str:
    proc = subprocess.run(
        [bash, "-c", 'printf %s "$BASH_VERSION"'], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30
    )
    return proc.stdout.strip() or "unknown"


def p95(samples: list) -> float:
    ordered = sorted(samples)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def time_hook(runs: int, bash: str) -> dict:
    """Wall time of `bash pre-tool-use.sh` with a Bash tool call on stdin, in milliseconds."""
    with tempfile.TemporaryDirectory(prefix="sg-measure-") as tmp:
        project = Path(tmp).resolve()
        (project / "package.json").write_text('{"name":"demo","scripts":{"test":"echo ok"}}\n', encoding="utf-8")
        payload = json.dumps(
            {
                "session_id": "measure",
                "transcript_path": "/dev/null",
                "cwd": str(project),
                "permission_mode": "default",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": LATENCY_COMMAND},
                "tool_use_id": "toolu_measure",
            }
        )
        env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(ROOT), CLAUDE_PROJECT_DIR=str(project))
        samples = []
        for i in range(WARMUP + runs):
            start = time.perf_counter()
            proc = subprocess.run(
                [bash, str(HOOK)], input=payload, cwd=str(project), env=env, capture_output=True, text=True, timeout=60
            )
            elapsed = (time.perf_counter() - start) * 1000.0
            if proc.returncode != 0 or proc.stdout.strip():
                raise RuntimeError(f"the hook did not allow `{LATENCY_COMMAND}` (exit {proc.returncode})")
            if i >= WARMUP:
                samples.append(elapsed)
    return {
        "runs": runs,
        "command": LATENCY_COMMAND,
        "mean": round(sum(samples) / len(samples), 1),
        "p95": round(p95(samples), 1),
    }


def measure(runs: int, bash: str) -> dict:
    blocked, block_total, block_fails = run_table("must_block", bash)
    passed, pass_total, pass_fails = run_table("must_pass", bash)
    _, gap_total, gap_fails = run_table("known_gaps", bash)
    for line in block_fails + pass_fails + gap_fails:
        print(f"  case: {line}", file=sys.stderr)
    return {
        "schema": SCHEMA,
        "date": date.today().isoformat(),
        "parser": parser_used(),
        "bash": bash_version(bash),
        "platform": f"{sys.platform}-{platform.machine()}",
        "must_block": {
            "count": block_total,
            "blocked": blocked,
            "block_rate": round(blocked / block_total, 4) if block_total else 0.0,
        },
        "must_pass": {
            "count": pass_total,
            "blocked": pass_total - passed,
            "false_positive_rate": round((pass_total - passed) / pass_total, 4) if pass_total else 0.0,
        },
        "known_gaps": {"count": gap_total, "now_blocked": len(gap_fails)},
        "latency_ms": time_hook(runs, bash),
    }


def regressions(base: dict, now: dict, factor: float) -> list:
    problems = []
    if now["must_block"]["block_rate"] < base["must_block"]["block_rate"]:
        problems.append(f"block rate fell: {base['must_block']['block_rate']} -> {now['must_block']['block_rate']}")
    fp_before, fp_now = base["must_pass"]["false_positive_rate"], now["must_pass"]["false_positive_rate"]
    if fp_now > fp_before:
        problems.append(f"false-positive rate rose: {fp_before} -> {fp_now}")
    limit = base["latency_ms"]["p95"] * factor
    if now["latency_ms"]["p95"] > limit:
        problems.append(f"p95 latency {now['latency_ms']['p95']} ms is above {factor}x the baseline ({limit:.1f} ms)")
    return problems


def notices(base: dict, now: dict) -> list:
    """Changes worth a look that are not failures by themselves."""
    out = []
    before, after = base["known_gaps"]["count"], now["known_gaps"]["count"]
    if after != before:
        out.append(
            f"known gaps {before} -> {after}: check that each new row documents a bypass that was always there "
            "(and is classified in dev/gen_limits.py), not a row moved out of must_block.tsv"
        )
    if now["known_gaps"].get("now_blocked"):
        out.append(f"{now['known_gaps']['now_blocked']} known gap(s) are now blocked: move them to must_block.tsv")
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", type=int, default=40, help="timed hook invocations (default 40)")
    parser.add_argument("--bash", default="/bin/bash", help="bash that runs the hooks (default /bin/bash)")
    parser.add_argument("--check", action="store_true", help="compare with dev/metrics.json instead of writing it")
    parser.add_argument("--latency-factor", type=float, default=2.0, help="allowed p95 growth in --check (default 2)")
    parser.add_argument("--json", action="store_true", help="print the measured metrics as JSON")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")

    try:
        now = measure(args.runs, args.bash)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"measure: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(now, indent=2))
    else:
        mb, mp, lat = now["must_block"], now["must_pass"], now["latency_ms"]
        print(
            f"must_block {mb['blocked']}/{mb['count']} (rate {mb['block_rate']}); "
            f"must_pass {mp['blocked']}/{mp['count']} wrongly blocked (rate {mp['false_positive_rate']}); "
            f"known_gaps {now['known_gaps']['count']}; "
            f"PreToolUse mean {lat['mean']} ms, p95 {lat['p95']} ms over {lat['runs']} runs "
            f"(parser={now['parser']}, bash={now['bash']})"
        )

    if not args.check:
        METRICS.write_text(json.dumps(now, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {METRICS.relative_to(ROOT)}")
        return 0

    base = json.loads(METRICS.read_text(encoding="utf-8"))
    problems = regressions(base, now, args.latency_factor)
    for notice in notices(base, now):
        print(f"NOTICE: {notice}")
    for problem in problems:
        print(f"REGRESSION: {problem}")
    if not problems:
        print(f"no regression against dev/metrics.json ({base['date']})")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
