"""The `Finding` record and its JSON and human renderers.

A finding is one thing the audit says is missing or wrong, with a stable id, a
severity, the exact fix, and the settings scope it concerns. A *passed* check is
recorded too, with the scope or scopes that satisfied it, so the same report
serves an individual (user settings), a team (project settings) and an
organisation (managed settings).

Nothing rendered here ever contains a secret value: callers put names, lengths
and paths into `detail`, never values.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("high", "medium", "low", "info")
SCOPES = ("user", "project", "local", "managed", "machine")

#: Severities that make the audit exit 1.
GATING = ("high", "medium")


@dataclass
class Finding:
    """One failed check."""

    id: str
    severity: str
    title: str
    detail: str
    fix: str
    scope: str
    #: Hypothetical paths the check used as probes. They illustrate the gap and
    #: are NOT files found on disk.
    example_paths: list = field(default_factory=list)
    #: Names of matching files or stores that do exist (never opened).
    existing: list = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")
        if self.scope not in SCOPES:
            raise ValueError(f"unknown scope {self.scope!r}")

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Passed:
    """One check that holds, and where it is satisfied."""

    id: str
    title: str
    scopes: list = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def sort_key(finding: Finding) -> tuple:
    return (SEVERITIES.index(finding.severity), finding.id)


def summary_counts(findings: list) -> dict:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def gating(findings: list) -> list:
    return [f for f in findings if f.severity in GATING]


def render_json(payload: dict) -> str:
    import json

    return json.dumps(payload, indent=2, sort_keys=False) + "\n"


def _indent(text: str, prefix: str) -> str:
    return "\n".join(prefix + line if line else line for line in text.splitlines())


def render_human(
    header_lines: list,
    findings: list,
    passed: list,
    skipped: list,
    summary_line: str,
) -> str:
    """The grouped report: findings by severity with their fixes, then passes."""
    out = list(header_lines)
    ordered = sorted(findings, key=sort_key)
    for severity in SEVERITIES:
        group = [f for f in ordered if f.severity == severity]
        if not group:
            continue
        out.append("")
        out.append(severity.upper())
        for finding in group:
            out.append(f"  {finding.id}  {finding.title}  [{finding.scope}]")
            if finding.detail:
                out.append(_indent(finding.detail, "         "))
            if finding.example_paths:
                out.append(
                    _indent(
                        "Hypothetical example paths (not files found here): " + ", ".join(finding.example_paths),
                        "         ",
                    )
                )
            if finding.existing:
                out.append(_indent("Exists here (name only, not opened): " + ", ".join(finding.existing), "         "))
            out.append(_indent("Fix: " + finding.fix, "         "))
    if passed:
        out.append("")
        out.append("PASSED")
        for item in sorted(passed, key=lambda p: p.id):
            where = ", ".join(item.scopes) if item.scopes else "-"
            line = f"  {item.id}  {item.title}  ({where})"
            if item.note:
                line += "  " + item.note
            out.append(line)
    if skipped:
        out.append("")
        out.append("SKIPPED (not measured, not passed)")
        for item in skipped:
            out.append("  " + item)
    out.append("")
    out.append(summary_line)
    return "\n".join(out) + "\n"
