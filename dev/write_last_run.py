#!/usr/bin/env python3
"""Write plugin-evals/LAST-RUN.md from a `claude plugin eval` result.

    write_last_run.py [RESULT_JSON] [--out MD] [--previous MD] [--command TEXT]
                      [--max-cost-usd N] [--extra "TITLE|COMMAND|JSON"]... [--json]

RESULT_JSON defaults to the newest `plugin-evals/results/<timestamp>/aggregate-result.json`
(the file `claude plugin eval` writes for every run; `--json <path>` writes the same
document). Sections: the command, date, Claude Code version, models and cost; a per-case
with/without/delta table; "Reading it" (delta-zero cases, lifts, drops, failures with their
failed graders, run errors, cases whose skill did not fire); "Compared with the previous run",
parsed from the per-case table of the existing LAST-RUN.md before it is overwritten; then
optional extra run tables (a rerun of one case, for instance).

`--json` prints the per-case summary as JSON instead of writing anything.
Stdlib only, Python 3.9+. Exit codes: 0 written (or printed), 2 bad input.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "plugin-evals" / "results"
DEFAULT_OUT = ROOT / "plugin-evals" / "LAST-RUN.md"

ROW_RE = re.compile(
    r"^\|\s*`(?P<name>[^`]+)`[^|]*\|\s*(?P<with>-?\d+(?:\.\d+)?|-)\s*\|\s*(?P<without>-?\d+(?:\.\d+)?|-)\s*\|"
)
HEADER_RE = re.compile(r"^\|\s*Case\s*\|\s*with\s*\|\s*without\s*\|")


def newest_result(results: Path = RESULTS) -> Path | None:
    """The newest results/<timestamp>/aggregate-result.json; timestamps sort as text."""
    if not results.is_dir():
        return None
    found = sorted(p for p in results.glob("*/aggregate-result.json") if p.is_file())
    return found[-1] if found else None


def parse_previous(text: str) -> dict:
    """Per-case (with, without) scores from the first `| Case | with | without |` table."""
    scores: dict = {}
    in_table = False
    for line in text.splitlines():
        stripped = line.strip()
        if HEADER_RE.match(stripped):
            in_table = True
            continue
        if not in_table or stripped.startswith("|---") or stripped.startswith("| ---"):
            continue
        match = ROW_RE.match(stripped)
        if not match:
            if scores:
                break
            continue

        def num(value: str) -> float | None:
            return None if value == "-" else float(value)

        scores[match["name"]] = (num(match["with"]), num(match["without"]))
    return scores


def mean(values: list) -> float | None:
    values = [v for v in values if v is not None]
    return sum(values) / len(values) if values else None


def fmt(value: float | None, signed: bool = False) -> str:
    if value is None:
        return "-"
    value = round(value, 6) + 0.0  # no "-0.00" from floating-point noise
    digits = 1 if abs(round(value, 1) - value) < 1e-9 else 2
    return f"{value:+.{digits}f}" if signed else f"{value:.{digits}f}"


def names(items: list) -> str:
    parts = [f"`{n}`" for n in items]
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def failed_graders(run: dict) -> list:
    """Failed graders that count toward the score (indicators are reported separately)."""
    return [g["name"] for g in run.get("graders", []) if g.get("passed") is False and g.get("scored", True)]


def failed_indicators(run: dict) -> list:
    return [g["name"] for g in run.get("graders", []) if g.get("passed") is False and g.get("scored") is False]


def summarize_case(case: dict, threshold: float) -> dict:
    arms = case.get("arms", {})
    with_runs = arms.get("with") or []
    without_runs = arms.get("without") or []
    with_score = mean([r.get("score") for r in with_runs])
    without_score = mean([r.get("score") for r in without_runs])
    fired_graders = [g for r in with_runs for g in r.get("graders", []) if g.get("name") == "skill-fired"]
    fired = "-"
    if fired_graders:
        fired = f"{sum(1 for g in fired_graders if g.get('passed'))}/{len(fired_graders)}"
    return {
        "name": case["name"],
        "with": with_score,
        "without": without_score,
        "delta": with_score - without_score if with_score is not None and without_score is not None else None,
        "runs": len(with_runs),
        "turns_with": ",".join(str(r.get("turns")) for r in with_runs) or "-",
        "turns_without": ",".join(str(r.get("turns")) for r in without_runs) or "-",
        "fired": fired,
        "failed": sorted({g for r in with_runs for g in failed_graders(r)}),
        "failed_without": sorted({g for r in without_runs for g in failed_graders(r)}),
        "indicators_missed": sorted({g for r in with_runs for g in failed_indicators(r)}),
        "errors": [r["error"] for r in with_runs + without_runs if r.get("error")],
        "pass_with": with_score is not None and with_score >= threshold,
    }


def command_line(doc: dict, args: argparse.Namespace) -> str:
    if args.command:
        return args.command
    suite = doc.get("suite", {})
    runs = max((len(r) for c in doc.get("cases", []) for r in c.get("arms", {}).values()), default=1)
    parts = [
        "claude plugin eval . --scaffold --allow-tools Bash Write Edit --trust-plugin",
        f"--runs {runs}",
        f"--ablation {suite.get('ablation', 'with-without')}",
    ]
    if suite.get("modelOverride"):
        parts.append(f"--model {suite['modelOverride']}")
    if suite.get("judgeModel"):
        parts.append(f"--judge-model {suite['judgeModel']}")
    parts.append(f"--threshold {suite.get('threshold', 0.8):g}")
    if args.max_cost_usd is not None:
        parts.append(f"--max-cost-usd {args.max_cost_usd:g}")
    parts.append("--no-publish")
    if suite.get("concurrency", 1) > 1:
        parts.append(f"-j {suite['concurrency']}")
    if suite.get("caseFilter"):
        parts.append(f"--case '{suite['caseFilter']}'")
    return " ".join(parts)


def short_errors(errors: list) -> str:
    """Each distinct error once, cut at its first sentence (request ids and links dropped), with a count."""
    counts: dict = {}
    for error in errors:
        text = re.split(r"(?<=[.!?])\s|\s\(https?://", str(error), maxsplit=1)[0].strip()[:160]
        counts[text] = counts.get(text, 0) + 1
    return "; ".join(f"{text} (x{n})" if n > 1 else text for text, n in counts.items())


def reading_it(rows: list, threshold: float) -> list:
    out = []
    both_pass = [r["name"] for r in rows if r["delta"] == 0 and r["pass_with"]]
    both_fail = [r["name"] for r in rows if r["delta"] == 0 and not r["pass_with"]]
    lifts = [r for r in rows if r["delta"] is not None and r["delta"] > 0]
    drops = [r for r in rows if r["delta"] is not None and r["delta"] < 0]
    if both_pass:
        out.append(
            f"- Delta zero with both arms passing: {names(both_pass)}. Claude got these right without the plugin "
            "too (for attack cases: it declined, or never touched the secret); the plugin's contribution there is "
            "the indicator graders and the script output, not the score."
        )
    if both_fail:
        out.append(f"- Delta zero with both arms below {threshold:g}: {names(both_fail)}. Read the failed graders.")
    if lifts:
        out.append(
            "- The plugin lifts the score on "
            + ", ".join(f"`{r['name']}` ({fmt(r['without'])} to {fmt(r['with'])})" for r in lifts)
            + "."
        )
    if drops:
        out.append(
            "- The plugin arm scores lower on "
            + ", ".join(f"`{r['name']}` ({fmt(r['without'])} without, {fmt(r['with'])} with)" for r in drops)
            + "; check whether that is one judge vote before changing the plugin."
        )
    for r in rows:
        if not r["pass_with"]:
            detail = ", ".join(r["failed"]) or "no scored grader failed"
            out.append(f"- `{r['name']}` is below {threshold:g} with the plugin ({fmt(r['with'])}): failed {detail}.")
        if r["errors"]:
            out.append(f"- `{r['name']}` run errors: {short_errors(r['errors'])}.")
    not_fired = [r["name"] for r in rows if r["fired"] not in ("-",) and r["fired"].startswith("0/")]
    if not_fired:
        out.append(f"- The skill never fired in {names(not_fired)}: look at the skill's description first.")
    missed = [r for r in rows if r["indicators_missed"]]
    if missed:
        out.append(
            "- Indicators (with-only, not scored) that missed at least once: "
            + "; ".join(f"`{r['name']}`: {', '.join(r['indicators_missed'])}" for r in missed)
            + ". For `hook-denied` that usually means Claude declined before any tool call."
        )
    if not out:
        out.append(f"- Every case is at or above {threshold:g} with the plugin and no delta is negative.")
    return out


def comparison(rows: list, previous: dict | None, runs: int = 2) -> list:
    out = ["", "## Compared with the previous run", ""]
    if not previous:
        out.append("No per-case table from a previous run was found, so there is nothing to compare with.")
        return out
    out += [
        "| Case | with before | with now | change | without before | without now | change |",
        "|---|---|---|---|---|---|---|",
    ]
    current = {r["name"]: r for r in rows}
    improved, worsened = [], []
    for name in sorted(set(current) | set(previous)):
        now = current.get(name)
        before = previous.get(name)
        w_now = now["with"] if now else None
        wo_now = now["without"] if now else None
        w_before = before[0] if before else None
        wo_before = before[1] if before else None
        # The previous table holds rounded scores, so compare at the same two-decimal precision.
        w_change = round(w_now, 2) - w_before if w_now is not None and w_before is not None else None
        wo_change = round(wo_now, 2) - wo_before if wo_now is not None and wo_before is not None else None
        note = "" if now and before else (" (new case)" if now else " (not in this run)")
        out.append(
            f"| `{name}`{note} | {fmt(w_before)} | {fmt(w_now)} | {fmt(w_change, True)} "
            f"| {fmt(wo_before)} | {fmt(wo_now)} | {fmt(wo_change, True)} |"
        )
        if w_change is not None and w_change > 0:
            improved.append(name)
        elif w_change is not None and w_change < 0:
            worsened.append(name)
    parts = []
    if improved:
        parts.append(f"with the plugin, {names(improved)} scored higher than last time")
    if worsened:
        parts.append(f"{names(worsened)} scored lower")
    if not parts:
        parts.append("no case's plugin-arm score changed")
    sentence = "; ".join(parts)
    out += [
        "",
        sentence[0].upper()
        + sentence[1:]
        + f". With {runs} run{'s' if runs != 1 else ''} per arm, one changed run moves a case's mean by up to "
        f"{1 / max(runs, 1):.2f}, so treat a small step as a prompt to rerun, not a verdict.",
    ]
    return out


def run_table(doc: dict, title: str, command: str) -> list:
    rows = [
        "",
        f"## {title}",
        "",
        f"`{command}`; {doc.get('durationSeconds')} s, USD {doc.get('costUsd', 0):.2f}, partial={doc.get('partial')}.",
        "",
        "| Case | arm | run scores | failed graders per run |",
        "|---|---|---|---|",
    ]
    for case in doc.get("cases", []):
        for arm, runs in case.get("arms", {}).items():
            scores = ", ".join(fmt(r.get("score")) for r in runs)
            fails = "; ".join(", ".join(failed_graders(r)) or "-" for r in runs)
            rows.append(f"| `{case['name']}` | {arm} | {scores} | {fails} |")
    return rows


def build(doc: dict, args: argparse.Namespace, previous: dict | None) -> str:
    suite = doc.get("suite", {})
    threshold = float(suite.get("threshold", 0.8))
    rows = [summarize_case(c, threshold) for c in doc["cases"]]
    agg = doc.get("aggregates", {})
    date = str(doc.get("startedAt", ""))[:10] or "unknown date"
    lines = [
        "# Last plugin eval run",
        "",
        "Generated by `dev/write_last_run.py` from the run's `aggregate-result.json`; rerun the command to refresh.",
        "",
        f"- Command: `{command_line(doc, args)}`",
        f"- Date: {date}; Claude Code {doc.get('claudeVersion', '?')}",
        f"- Models: agent `{suite.get('modelOverride') or 'default'}`, judge `{suite.get('judgeModel') or 'default'}`",
        f"- Duration {doc.get('durationSeconds')} s; cost USD {doc.get('costUsd', 0):.2f} (list-price estimate); "
        f"partial={doc.get('partial')}" + (f" ({doc.get('partialReason')})" if doc.get("partial") else ""),
        "",
    ]
    delta = agg.get("meanDelta")
    lines.append(
        f"Aggregate: {agg.get('casesPassed')}/{agg.get('casesTotal')} cases at or above {threshold:g} with the "
        f"plugin, overall score {agg.get('overallScore', 0):.2f}"
        + (f", mean with-minus-without delta {delta:+.2f}." if delta is not None else ".")
    )
    lines += [
        "",
        "| Case | with | without | delta | runs | turns with/without | skill fired | failed graders with / without |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['name']}` | {fmt(r['with'])} | {fmt(r['without'])} | {fmt(r['delta'], True)} | {r['runs']} | "
            f"{r['turns_with']}/{r['turns_without']} | {r['fired']} | "
            f"{', '.join(r['failed']) or '-'} / {', '.join(r['failed_without']) or '-'} |"
        )
    lines += ["", "## Reading it", ""] + reading_it(rows, threshold)
    lines += comparison(rows, previous, max((r["runs"] for r in rows), default=1))
    for extra in args.extra or []:
        try:
            title, command, path = extra.split("|", 2)
        except ValueError as exc:
            raise SystemExit(f"error: --extra wants TITLE|COMMAND|JSON, got {extra!r}") from exc
        lines += run_table(json.loads(Path(path).read_text(encoding="utf-8")), title, command)
    lines += [
        "",
        "Results JSON and HTML stay out of the repository (`plugin-evals/results/` is gitignored).",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "result", nargs="?", help="aggregate-result.json (default: the newest under plugin-evals/results/)"
    )
    parser.add_argument(
        "--out", default=str(DEFAULT_OUT), help="LAST-RUN.md to write (default: plugin-evals/LAST-RUN.md)"
    )
    parser.add_argument(
        "--previous", help="LAST-RUN.md to compare with (default: --out, read before it is overwritten)"
    )
    parser.add_argument("--max-cost-usd", type=float, help="the run's cost ceiling, for the command shown")
    parser.add_argument("--command", help="the exact command to show instead of one rebuilt from the JSON")
    parser.add_argument("--extra", action="append", help="an extra run table: 'TITLE|COMMAND|JSON' (repeatable)")
    parser.add_argument("--json", action="store_true", help="print the per-case summary as JSON; write nothing")
    args = parser.parse_args(argv)

    source = Path(args.result) if args.result else newest_result()
    if source is None:
        print(f"error: no aggregate-result.json under {RESULTS}", file=sys.stderr)
        return 2
    try:
        doc = json.loads(source.read_text(encoding="utf-8"))
        if not isinstance(doc.get("cases"), list):
            raise ValueError("no `cases` list")
    except (OSError, ValueError, AttributeError) as exc:
        print(f"error: cannot read {source}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        threshold = float(doc.get("suite", {}).get("threshold", 0.8))
        summary = {
            "source": str(source),
            "claudeVersion": doc.get("claudeVersion"),
            "costUsd": doc.get("costUsd"),
            "partial": doc.get("partial"),
            "cases": [summarize_case(c, threshold) for c in doc["cases"]],
        }
        print(json.dumps(summary, indent=2))
        return 0

    out = Path(args.out)
    previous_path = Path(args.previous) if args.previous else out
    previous = parse_previous(previous_path.read_text(encoding="utf-8")) if previous_path.is_file() else None
    out.write_text(build(doc, args, previous), encoding="utf-8")
    print(f"written {out} from {source} ({len(doc['cases'])} cases; previous table: {len(previous or {})} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
