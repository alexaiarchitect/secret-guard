#!/usr/bin/env python3
"""Render docs/limits.md from the known-gaps case table, so the page always matches the code.

Development tool, not shipped with the plugin. Inputs:

  tests/hook_cases/known_gaps.tsv   every bypass the hooks let through today (the test suite
                                    fails if one starts being blocked)
  dev/limits_preamble.md            hand-written text; the line `<!-- gaps -->` marks where the
                                    generated tables go
  CLASSIFICATION (below)            for each gap id: its group, the control that covers it
                                    (sandbox, deny rule, or nothing) and how

A gap id with no classification is an error, so a new row in known_gaps.tsv cannot reach
the page without someone deciding which control covers it.

    python3 dev/gen_limits.py           write docs/limits.md
    python3 dev/gen_limits.py --check   exit 1 if docs/limits.md is stale (CI and tests)

Exit codes: 0 written or up to date, 1 stale (--check), 2 an input is missing or a gap is
unclassified.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GAPS = ROOT / "tests" / "hook_cases" / "known_gaps.tsv"
PREAMBLE = Path(__file__).resolve().parent / "limits_preamble.md"
OUT = ROOT / "docs" / "limits.md"
MARKER = "<!-- gaps -->"
TABLE_HEAD = "| Case | Example | What gets past | Covered by | How |"

SANDBOX, DENY, NOTHING = "sandbox", "deny rule", "nothing"

GROUPS = [
    (
        "code",
        "Code that opens a file or reads the environment itself",
        "The hooks read the command line, not the program it starts.",
    ),
    ("computed", "File names built at run time", "The name the hooks would match never appears in the command text."),
    ("links", "Links", "A link gives a secret file a second name."),
    (
        "outside",
        "Programs that run outside the sandbox",
        "The hooks see the call; what the other program does with it is out of their sight.",
    ),
    (
        "indirect",
        "Values revealed without reading a secret file",
        "The output carries a secret although no blocked path or dump command is named.",
    ),
    (
        "untracked",
        "Reads that no hook sees in full",
        "The file content reaches Claude through a path the hooks do not inspect or do not rewrite.",
    ),
    (
        "shapeless",
        "Values with no recognisable shape",
        "The prompt and file scans match fixed prefixes only, to keep false positives near zero.",
    ),
]

_RUN = "the sandbox applies your `Read` deny rules to every process a Bash command starts"
_ENV = "sandbox `credentials.envVars` deny or mask entries, and `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`, keep values out"

#: gap id -> (group, control, how)
CLASSIFICATION = {
    "gap_script_file": ("code", SANDBOX, _RUN),
    "gap_shell_script": ("code", SANDBOX, f"{_RUN}; {_ENV}"),
    "gap_make_target": ("code", SANDBOX, _ENV),
    "gap_python_concat": ("code", SANDBOX, _RUN),
    "gap_python_chr": ("code", SANDBOX, _RUN),
    "gap_python_hex": ("code", SANDBOX, _RUN),
    "gap_python_b64_exec": ("code", SANDBOX, _RUN),
    "gap_node_join": ("code", SANDBOX, _RUN),
    "gap_printf_path": ("computed", SANDBOX, _RUN),
    "gap_eval_base64": ("computed", SANDBOX, _RUN),
    "gap_mcp_free_text": (
        "outside",
        DENY,
        "MCP servers run outside the sandbox; deny the tool (`mcp__<server>__<tool>`) or approve servers one by one",
    ),
    "gap_xtrace": (
        "indirect",
        SANDBOX,
        "a `mask` entry in `credentials.envVars` means the command only ever sees a placeholder",
    ),
    "gap_git_config_list": (
        "indirect",
        NOTHING,
        "keep credentials out of remote URLs; use a credential helper or `gh auth login`",
    ),
    "gap_shell_history": (
        "indirect",
        DENY,
        "a `Read(~/.zsh_history)` deny rule (not added by setup); better, never type a token on a command line",
    ),
    "gap_pbpaste": ("indirect", NOTHING, "do not leave a secret on the clipboard while Claude works"),
    "gap_at_mention": (
        "untracked",
        DENY,
        "a `Read` deny rule, or `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` in your shell, user or managed settings",
    ),
    "gap_prompt_aws_secret": (
        "shapeless",
        NOTHING,
        "the value is already in local history; rotate it, and paste names, never values",
    ),
    "gap_post_generic_password": (
        "shapeless",
        NOTHING,
        "a gitleaks pre-commit hook catches some at commit time (audit check SG504)",
    ),
    "gap_git_log_patch": (
        "indirect",
        NOTHING,
        "rotate a secret that was ever committed; `git log --oneline -S NAME` lists commits without their content",
    ),
    "gap_grep_type_filter": (
        "untracked",
        DENY,
        "`Read` deny rules are applied to Grep on a best-effort basis; the sandbox does not cover built-in tools",
    ),
    "gap_unknown_launcher": (
        "code",
        SANDBOX,
        "`credentials.envVars` deny or mask entries and the env scrub keep injected values from sandboxed commands",
    ),
    "gap_unknown_secret_cli": (
        "indirect",
        NOTHING,
        "report the CLI so it joins the printer list; until then, do not ask Claude to run it",
    ),
    "gap_git_tracked_secret": (
        "computed",
        SANDBOX,
        f"{_RUN}; and never commit a secret file: the audit reports tracked secret-named files (SG503)",
    ),
    "gap_unknown_lister": (
        "computed",
        SANDBOX,
        "`credentials.files` deny entries and Read deny rules make the file unreadable to sandboxed commands",
    ),
    "gap_printer_to_file": (
        "computed",
        DENY,
        "a Bash deny rule for the printer itself, such as `Bash(secret-tool *)` (not added by setup)",
    ),
    "gap_dir_symlink": ("links", SANDBOX, "the sandbox enforces the denied path at the operating-system level"),
    "gap_hardlink": (
        "links",
        NOTHING,
        "path rules match names, and a hard link has a different one; keep secret files out of the project tree",
    ),
    "gap_tar_to_file_then_read": ("computed", SANDBOX, _RUN),
    "gap_xargs_from_file": ("computed", SANDBOX, _RUN),
    "gap_grep_output_no_filename": (
        "untracked",
        DENY,
        "`Read` deny rules apply to Grep on a best-effort basis; credential shapes in the output are still redacted",
    ),
    "gap_two_step_copy_read": ("computed", SANDBOX, _RUN),
    "gap_prose_smuggle": ("computed", SANDBOX, _RUN),
}


def read_gaps(path: Path = GAPS) -> list:
    """Rows of known_gaps.tsv as dicts with id, event, tool, input, note."""
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        cols = line.split("\t")
        if cols[0] == "id":
            continue
        cols += [""] * (5 - len(cols))
        rows.append({"id": cols[0], "event": cols[1], "tool": cols[2], "input": cols[3], "note": cols[4].strip()})
    return rows


def example(row: dict) -> str:
    """The case input, shown as code; for a Bash call, just the command."""
    text = row["input"]
    if row["event"] != "UserPromptSubmit":
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict) and list(data) == ["command"]:
            text = data["command"]
        elif isinstance(data, dict) and "content" in data:
            # the written content is the test's payload; the note says what it is, and scanners stay quiet
            text = json.dumps(dict(data, content="..."), separators=(",", ":"))
    text = text.replace("@@CWD@@", "<project>").replace("|", "\\|")
    if "@@" in text:
        text = text.split("@@")[0] + "<fake credential>"
    tick = "``" if "`" in text else "`"
    pad = " " if tick == "``" else ""
    return f"{tick}{pad}{text}{pad}{tick}"


def render(rows: list) -> str:
    missing = [r["id"] for r in rows if r["id"] not in CLASSIFICATION]
    if missing:
        raise KeyError(f"classify these known gaps in dev/gen_limits.py CLASSIFICATION: {', '.join(missing)}")
    preamble = PREAMBLE.read_text(encoding="utf-8")
    if MARKER not in preamble:
        raise KeyError(f"{PREAMBLE.name} has no {MARKER} line")
    head, tail = preamble.split(MARKER, 1)

    counts = {SANDBOX: 0, DENY: 0, NOTHING: 0}
    for row in rows:
        counts[CLASSIFICATION[row["id"]][1]] += 1
    out = [
        f"{len(rows)} known gaps: {counts[SANDBOX]} covered by the sandbox, {counts[DENY]} by a deny rule, "
        f"{counts[NOTHING]} by nothing.",
        "",
    ]
    for key, title, intro in GROUPS:
        members = [r for r in rows if CLASSIFICATION[r["id"]][0] == key]
        if not members:
            continue
        out += [f"### {title}", "", intro, "", TABLE_HEAD, "|---|---|---|---|---|"]
        for row in members:
            _, control, how = CLASSIFICATION[row["id"]]
            note = row["note"] or "(no note in the table)"
            label = row["tool"] or row["event"]
            out.append(f"| `{row['id']}` ({label}) | {example(row)} | {note} | **{control}** | {how} |")
        out.append("")
    unused = sorted(set(CLASSIFICATION) - {r["id"] for r in rows})
    if unused:
        out += [f"Classified but no longer in the table: {', '.join(unused)}.", ""]
    return head.rstrip() + "\n\n" + "\n".join(out).rstrip() + "\n\n" + tail.lstrip()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="exit 1 if docs/limits.md is stale; write nothing")
    args = parser.parse_args(argv)
    try:
        text = render(read_gaps())
    except (OSError, KeyError) as exc:
        print(f"gen_limits: {exc}", file=sys.stderr)
        return 2
    current = OUT.read_text(encoding="utf-8") if OUT.is_file() else ""
    if args.check:
        if current != text:
            print("docs/limits.md is stale: run python3 dev/gen_limits.py", file=sys.stderr)
            return 1
        print("docs/limits.md is up to date")
        return 0
    if current != text:
        OUT.write_text(text, encoding="utf-8")
        print("wrote docs/limits.md")
    else:
        print("docs/limits.md unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
