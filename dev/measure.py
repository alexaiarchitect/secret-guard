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
               over N runs (after 3 warm-up runs), started the way Claude Code starts it, in a
               near-empty project (the "simple" case, kept for comparison with older baselines)
  latency_cases  the same for realistic cases, in a project with a fake .env, a secrets/
               folder, nested source files and node_modules: the simple command there
               (bash_project), a recursive grep sweep that is denied (grep_sweep), and
               PostToolUse on a Bash result of a few KB without secrets (post_bash), PostToolUse on a
               Read result of the same size (post_read), a prompt with an @-mention of a source file
               (prompt_at), and a Bash call reading a source file with a session taint store of 50
               entries (bash_taint: the store and the hard-link check), and PostToolUse on a 5,000-line
               log with secret-named assignments and URL passwords (post_big; in --check it must also
               stay under 1 s p95, whatever the baseline)
  parser, bash, platform, date

    python3 dev/measure.py [--runs N] [--bash PATH] [--check] [--latency-factor F] [--json]

Without --check it writes dev/metrics.json. With --check it writes nothing and fails
on a regression against the committed file: block rate down, false-positive rate up,
or p95 latency above F times the committed p95 (default 2.0), for the simple case and
for each realistic case the baseline has; and post_big above 1000 ms p95 (scaled by F/2
when F is above 2, for slow shared runners). More rows in must_block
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
POST_HOOK = ROOT / "hooks" / "post-tool-use.sh"
PROMPT_HOOK = ROOT / "hooks" / "user-prompt-submit.sh"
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


# Fake value for the realistic project: obviously fake, assembled so no file holds a provider-shaped string.
FAKE_VALUE = "sk_" + "test_DEMO_ONLY_" + "FAKE" * 4
SWEEP_COMMAND = "grep -rn foo ."
PROMPT_AT = "look at @src/module1/index.ts and fix the failing test"
TAINT_COMMAND = "cat src/module1/index.ts"
POST_OUTPUT = "".join(f"src/module{i}/index.ts:{i}: export const value{i} = compute({i});\n" for i in range(60))
# a large log: 5,000 lines, one in ten a secret-named assignment and one in ten a URL with a password (fake values)
BIG_LINES = 5000
BIG_OUTPUT = "".join(
    (f"DB_PASSWORD=Demo-{i:05d}-FAKE-value\n" if i % 10 == 0 else "")
    + (f"remote: https://bob:demo{i:05d}x@example.com/x.git\n" if i % 10 == 5 else "")
    + (f"src/module{i}/index.ts:{i}: export const value{i} = compute({i});\n" if i % 5 else "")
    for i in range(BIG_LINES)
)
#: post_big must stay under this p95 (ms) whatever the baseline: a slower hook gets near Claude Code's 10 s timeout
BIG_P95_LIMIT_MS = 1000.0


def make_project(project: Path) -> None:
    """A project with secrets next to the code, the shape the hooks see every day."""
    (project / "package.json").write_text('{"name":"demo","scripts":{"test":"echo ok"}}\n', encoding="utf-8")
    (project / ".env").write_text(f"STRIPE_SECRET_KEY={FAKE_VALUE}\nAPI_URL=http://localhost\n", encoding="utf-8")
    (project / ".env.example").write_text("STRIPE_SECRET_KEY=\nAPI_URL=\n", encoding="utf-8")
    (project / "secrets").mkdir()
    (project / "secrets" / "db.json").write_text(f'{{"password":"{FAKE_VALUE}"}}\n', encoding="utf-8")
    for i in range(30):
        folder = project / "src" / f"module{i}"
        folder.mkdir(parents=True)
        (folder / "index.ts").write_text(f"export const value{i} = {i};\n", encoding="utf-8")
        (folder / "util.ts").write_text("// foo\n", encoding="utf-8")
    for i in range(200):
        folder = project / "node_modules" / f"pkg{i}"
        folder.mkdir(parents=True)
        (folder / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")


def payload(project: Path, event: str, command: str, response=None, tool: str = "Bash", tool_input=None) -> str:
    data = {
        "session_id": "measure",
        "transcript_path": "/dev/null",
        "cwd": str(project),
        "permission_mode": "default",
        "hook_event_name": event,
    }
    if event == "UserPromptSubmit":
        data["prompt"] = command
    else:
        data["tool_name"] = tool
        data["tool_input"] = tool_input if tool_input is not None else {"command": command}
        data["tool_use_id"] = "toolu_measure"
    if response is not None:
        data["tool_response"] = response
    return json.dumps(data)


def time_case(
    runs: int, bash: str, hook: Path, project: Path, stdin: str, expect: str, label: str, env_extra=None
) -> dict:
    """Wall time of `bash HOOK` with STDIN, in milliseconds; expect is "pass" (no output), "deny" or "redact"."""
    env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(ROOT), CLAUDE_PROJECT_DIR=str(project))
    env.pop("CLAUDE_PLUGIN_DATA", None)
    env.update(env_extra or {})
    samples = []
    for i in range(WARMUP + runs):
        start = time.perf_counter()
        proc = subprocess.run(
            [bash, str(hook)], input=stdin, cwd=str(project), env=env, capture_output=True, text=True, timeout=60
        )
        elapsed = (time.perf_counter() - start) * 1000.0
        if '"permissionDecision":"deny"' in proc.stdout:
            got = "deny"
        elif '"updatedToolOutput"' in proc.stdout:
            got = "redact"
        else:
            got = "pass" if not proc.stdout.strip() else "?"
        if proc.returncode != 0 or got != expect:
            raise RuntimeError(f"case {label}: expected {expect}, got {got} (exit {proc.returncode})")
        if i >= WARMUP:
            samples.append(elapsed)
    return {"mean": round(sum(samples) / len(samples), 1), "p95": round(p95(samples), 1)}


def time_hook(runs: int, bash: str) -> dict:
    """The simple case: `bash pre-tool-use.sh` with a Bash tool call in a near-empty project."""
    with tempfile.TemporaryDirectory(prefix="sg-measure-") as tmp:
        project = Path(tmp).resolve()
        (project / "package.json").write_text('{"name":"demo","scripts":{"test":"echo ok"}}\n', encoding="utf-8")
        stdin = payload(project, "PreToolUse", LATENCY_COMMAND)
        result = time_case(runs, bash, HOOK, project, stdin, "pass", "simple")
    return {"runs": runs, "command": LATENCY_COMMAND, **result}


def time_cases(runs: int, bash: str) -> dict:
    """The realistic cases, in one project with secrets next to the code."""
    with (
        tempfile.TemporaryDirectory(prefix="sg-measure-") as tmp,
        tempfile.TemporaryDirectory(prefix="sg-measure-data-") as dtmp,
    ):
        project = Path(tmp).resolve()
        make_project(project)
        response = {"stdout": POST_OUTPUT, "stderr": "", "interrupted": False, "isImage": False}
        read_file = str(project / "src" / "module1" / "index.ts")
        read_response = {
            "type": "text",
            "file": {
                "filePath": read_file,
                "content": POST_OUTPUT,
                "numLines": POST_OUTPUT.count("\n"),
                "startLine": 1,
                "totalLines": POST_OUTPUT.count("\n"),
            },
        }
        # a session taint store with 50 entries (copies made by earlier calls), outside the project
        data = Path(dtmp).resolve()
        (data / "taint").mkdir(parents=True, exist_ok=True)
        (data / "taint" / "measure").write_text("".join(f"/tmp/sg-measure-copy{i}\n" for i in range(50)))
        cases = {
            "bash_project": (HOOK, payload(project, "PreToolUse", LATENCY_COMMAND), "pass", LATENCY_COMMAND),
            "grep_sweep": (HOOK, payload(project, "PreToolUse", SWEEP_COMMAND), "deny", SWEEP_COMMAND),
            "post_bash": (
                POST_HOOK,
                payload(project, "PostToolUse", "grep -rn export src", response),
                "pass",
                f"PostToolUse, {len(POST_OUTPUT)} bytes of output",
            ),
            "post_read": (
                POST_HOOK,
                payload(project, "PostToolUse", "", read_response, tool="Read", tool_input={"file_path": read_file}),
                "pass",
                f"PostToolUse Read, {len(POST_OUTPUT)} bytes of content",
            ),
            "prompt_at": (
                PROMPT_HOOK,
                payload(project, "UserPromptSubmit", PROMPT_AT),
                "pass",
                PROMPT_AT,
            ),
            "bash_taint": (
                HOOK,
                payload(project, "PreToolUse", TAINT_COMMAND),
                "pass",
                TAINT_COMMAND + " (store of 50)",
            ),
            "post_big": (
                POST_HOOK,
                payload(
                    project,
                    "PostToolUse",
                    "cat app.log",
                    {"stdout": BIG_OUTPUT, "stderr": "", "interrupted": False, "isImage": False},
                ),
                "redact",
                f"PostToolUse, {BIG_LINES} lines with secret-named assignments and URL passwords",
            ),
        }
        out = {}
        for name, (hook, stdin, expect, what) in cases.items():
            extra = {"CLAUDE_PLUGIN_DATA": str(data)} if name == "bash_taint" else None
            out[name] = {"what": what, **time_case(runs, bash, hook, project, stdin, expect, name, extra)}
    return out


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
        "latency_cases": time_cases(runs, bash),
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
    big = now.get("latency_cases", {}).get("post_big")
    big_limit = BIG_P95_LIMIT_MS * max(1.0, factor / 2.0)
    if big is not None and big["p95"] > big_limit:
        problems.append(f"post_big: p95 latency {big['p95']} ms is above the absolute limit of {big_limit:.0f} ms")
    for name, case in base.get("latency_cases", {}).items():
        got = now.get("latency_cases", {}).get(name)
        if got is not None and got["p95"] > case["p95"] * factor:
            problems.append(
                f"{name}: p95 latency {got['p95']} ms is above {factor}x the baseline ({case['p95'] * factor:.1f} ms)"
            )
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
        for name, case in now["latency_cases"].items():
            print(f"  {name}: mean {case['mean']} ms, p95 {case['p95']} ms ({case['what']})")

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
