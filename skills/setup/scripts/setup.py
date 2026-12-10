#!/usr/bin/env python3
"""Propose, show and (only with --apply) write secret-guard's settings, add-only.

A plugin cannot ship permission rules or sandbox settings, so this script puts
them where Claude Code reads them. It only ever adds: missing deny and ask
rules, missing sandbox entries, missing .gitignore lines. It never removes or
rewrites a rule, never adds an allow rule, never loosens a mode or flips a
stricter boolean, and never writes without --apply. Before changing a file it
saves a timestamped copy next to it. A settings file with comments, invalid
JSON, numbers JSON cannot hold (Infinity), duplicate keys or invalid Unicode is
refused (exit 2), never rewritten. A settings file or .gitignore that is a
symlink, or that sits in a symlinked `.claude` directory, is refused too: setup
never reads or writes through a link, with one opt-in exception: `--target user
--follow-symlink` writes through a symlinked ~/.claude/settings.json (a dotfiles
link) to its real file, after checking that the real file is a regular file you
own, with one hard link, not group- or other-writable and not a secret path, in a
folder you own that is not group- or other-writable. The link is re-checked right
before the write, the backup goes next to the real file, and the link stays a
link. A symlinked .claude directory is still refused. Existing entries it leaves alone but that
may not work (a non-boolean `sandbox.enabled`, a credential entry with an
unknown mode) are named in a warning.

Targets:

  project  .claude/settings.json gets the deny and ask rules and
           `sandbox.filesystem.denyRead` for the project's secret files (the fixed
           top-level names plus the secret files found in the project, by name;
           never opened); .gitignore gets the secret file patterns. Never sandbox
           `mask` or plugin options: Claude Code ignores both in project settings.
  user     ~/.claude/settings.json gets the home credential-store deny rules (in
           `~/` form; a single leading `/` would mean ~/.claude) and the strict
           sandbox block (with `sandbox.credentials.preset: "standard"`, the
           built-in list of saved logins, set explicitly), plus `--env-var` and
           `--allow-domain` entries. `--disable-file-mentions` also sets
           `env.CLAUDE_CODE_DISABLE_FILE_MENTIONS: "1"` (opt-in). A `mask`
           entry also adds `network.tlsTerminate: {}`, which is experimental.
           `--block-outside-reads` also sets
           `permissions.blockReadsOutsideWorkingDirectories: true`.
  managed  prints a complete managed-settings.json for an organisation and
           writes nothing; administrators deploy it (MDM, file or server-managed).
           `--block-outside-reads` adds
           `permissions.blockReadsOutsideWorkingDirectories: true` to it (not in
           the template by default: it changes what every developer can read).

    setup.py [PROJECT_DIR] --target user|project|managed
             [--env-var NAME[:deny|mask[:host,host]]]... [--allow-domain D]...
             [--block-outside-reads] [--disable-file-mentions] [--follow-symlink] [--ref SHA]
             [--dry-run|--apply] [--json]
             [--home DIR]

--dry-run (the default) prints a preview of every file that would change: the
entries being added as `+` lines, and for what is already there only key
paths and counts. A value already in a file is never printed, in any mode.
It also prints, never writes, the shell-profile line for
CLAUDE_CODE_SUBPROCESS_ENV_SCRUB and the per-clone install command for teams.

Exit codes: 0 done (or nothing to do), 2 usage error, a file it refuses to
modify, or a file it could not write (for example inside Claude Code's
sandbox; the message prints the exact command to run in a terminal, and no
partial file or backup is left). No network calls and no subprocesses.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))

from secret_guard import EXIT_OK, EXIT_USAGE  # noqa: E402
from secret_guard import catalogue as cat  # noqa: E402
from secret_guard.merge import (  # noqa: E402
    MergeRefused,
    conflicts,
    dump_settings,
    merge_gitignore,
    merge_settings,
    render_gitignore_preview,
    render_settings_preview,
)
from secret_guard.safefs import (  # noqa: E402
    UnsafePath,
    WriteFailed,
    check_follow_target,
    check_writable_path,
    link_problem,
    read_text,
    write_atomic,
)
from secret_guard.settings_io import (  # noqa: E402
    SettingsError,
    config_dir_from_env,
    load_json_object,
    parse_settings_text,
    user_settings_path,
)
from secret_guard.shapes import secret_names  # noqa: E402

PLUGIN_ROOT = Path(__file__).resolve().parents[3]

NOTES_COMMON = [
    f"Shell profile line (not written; add it yourself, e.g. to ~/.zshrc): {cat.SCRUB_PROFILE_LINE}",
    "The scrub keeps GITHUB_TOKEN and GH_TOKEN; list them with --env-var to hide them from sandboxed commands.",
]


BACKUP_NOTE = (
    "The backup holds a copy of the previous file, including any env values in it. The `*.bak-*` line that "
    "--target project adds to .gitignore keeps it out of git; delete it once you no longer need it."
)


class Plan:
    """One file's proposed change. Holds the parsed content but never prints it."""

    def __init__(
        self,
        path: Path,
        root: Path,
        label: str,
        exists: bool,
        new: str,
        changes: list,
        preview: str,
        verify,
        warnings=None,
    ):
        self.path = path
        self.root = root
        self.label = label
        self.exists = exists
        self.new = new
        self.changes = changes
        self.warnings = warnings or []
        self._preview = preview
        self.verify = verify
        self.backup = ""
        self.follow = None  # a safefs.FollowTarget when the file is written through a symlink

    @property
    def changed(self) -> bool:
        return bool(self.changes)

    def preview(self) -> str:
        return self._preview if self.changed else ""

    def to_dict(self) -> dict:
        out = {
            "path": str(self.path),
            "exists": self.exists,
            "changed": self.changed,
            "changes": self.changes,
            "warnings": [w["message"] for w in self.warnings],
            "preview": self.preview(),
            "backup": self.backup,
        }
        if self.follow is not None:
            out["followed_symlink"] = {"link": str(self.follow.link), "target": str(self.follow.real)}
        return out


def _refuse_links(path: Path, write_root: Path) -> None:
    problem = link_problem(path, write_root)
    if problem:
        raise UnsafePath(path, problem)


def plan_settings(path: Path, label: str, additions: dict, write_root: Path) -> Plan:
    _refuse_links(path, write_root)
    exists = os.path.lexists(str(path))
    if exists:
        if not path.is_file():
            raise MergeRefused(f"{path} exists but is not a regular file")
        existing = load_json_object(path, base=path.parent)
        old_text = read_text(path, path.parent, strict=True)
    else:
        existing = {"$schema": cat.SCHEMA_URL}
        old_text = ""
    merged, changes = merge_settings(existing, additions)
    warnings = conflicts(existing, additions)
    new = dump_settings(merged, old_text) if changes else old_text
    preview = render_settings_preview(label, exists, existing if exists else {}, changes, [])

    def verify(text: str) -> bool:
        return parse_settings_text(text, path) == merged

    return Plan(path, write_root, label, exists, new, changes, preview, verify, warnings)


def _tilde(path: Path, home: Path) -> str:
    try:
        return "~/" + path.relative_to(home).as_posix()
    except ValueError:
        return str(path)


def plan_gitignore(project: Path) -> Plan:
    path = project / ".gitignore"
    _refuse_links(path, project)
    exists = os.path.lexists(str(path))
    if exists and not path.is_file():
        raise MergeRefused(f"{path} exists but is not a regular file")
    old = read_text(path, project, strict=True) if exists else ""
    new, added = merge_gitignore(old, cat.GITIGNORE_ENTRIES)
    changes = [{"op": "add", "path": ".gitignore", "value": a} for a in added]
    preview = render_gitignore_preview(".gitignore", exists, old, added)
    return Plan(path, project, ".gitignore", exists, new, changes, preview, lambda text: text == new)


FOLLOW_HINT = (
    "If it is a dotfiles link you trust, re-run with --follow-symlink to write through it to its real file "
    "(user settings only; the real file must be yours, not shared and not writable by others)."
)


def plan_user_settings(path: Path, label: str, additions: dict, write_root: Path, follow: bool) -> Plan:
    """The user settings plan; with `follow`, a symlinked settings file is written through to its checked target."""
    if not (follow and path.is_symlink()):
        return plan_settings(path, label, additions, write_root)
    problem = link_problem(path.parent, write_root)
    if problem:
        raise UnsafePath(path.parent, problem + " (--follow-symlink covers only the settings file itself)")
    target = check_follow_target(path)
    plan = plan_settings(target.real, label, additions, target.real.parent)
    plan.follow = target
    return plan


def managed_output(env_vars, domains, ref, block_outside_reads=False) -> dict:
    data = cat.managed_settings(
        ref=ref or cat.REF_PLACEHOLDER, env_vars=env_vars, domains=domains, block_outside_reads=block_outside_reads
    )
    notes = [
        "Print-only: deploy this as managed-settings.json (macOS: /Library/Application Support/ClaudeCode/, "
        "Linux/WSL: /etc/claude-code/, Windows: C:\\Program Files\\ClaudeCode\\), through MDM, or paste it into "
        "claude.ai Organization settings > Claude Code > Managed settings. setup never writes system paths.",
        "templates/README.md cites the documentation page for every key.",
    ]
    if not ref:
        notes.append(
            f"Replace {cat.REF_PLACEHOLDER} with the full 40-character lowercase commit SHA you reviewed "
            "(needs Claude Code "
            "v2.1.324+), or pass --ref."
        )
    if not (data["sandbox"].get("network") or {}).get("allowedDomains"):
        notes.append(
            "Add your organisation's hosts with --allow-domain; without an allowlist each new host is "
            "decided by the permission mode."
        )
    if any(e.get("mode") == "mask" for e in env_vars):
        notes.append(
            "mask entries add sandbox.network.tlsTerminate {} (experimental); server-managed delivery of "
            "mask or tlsTerminate shows users an approval dialog."
        )
    notes.append(
        "Deploy this file as printed. pluginConfigs for cc-plugin-sec-default@builtin sets allowManagedModsOnly, "
        "which stops user-installed mods from overriding the hooks' denials (docs: plugins/mods/admin)."
    )
    if block_outside_reads:
        notes.append(
            "permissions.blockReadsOutsideWorkingDirectories makes Claude's file tools refuse reads outside the "
            "working directories for everyone (Claude Code v2.1.257+); developers add a folder with /add-dir."
        )
    notes.append(
        "Optional and not included: permissions.blockReadsOutsideWorkingDirectories (--block-outside-reads adds "
        "it) makes Claude's file tools refuse reads outside the working directories for everyone; "
        "allowManagedHooksOnly switches off every user, project and other plugin "
        "hook (secret-guard keeps running because it is force-enabled here); "
        "permissions.disableBypassPermissionsMode removes bypass mode for everyone; strictKnownMarketplaces or "
        "blockedMarketplaces, disableSideloadFlags and strictPluginOnlyCustomization limit where plugins, "
        "skills and hooks may come from (templates/README.md gives each side effect). Add them only on purpose."
    )
    return {"managed_settings": data, "notes": notes}


def rerun_command(args, project: Path) -> str:
    """The exact command, with absolute paths, for the user to run outside Claude Code."""
    import shlex

    argv = ["python3", str(Path(__file__).resolve()), str(Path(project).resolve()), "--target", args.target]
    for spec in args.env_var:
        argv += ["--env-var", spec]
    for domain in args.allow_domain:
        argv += ["--allow-domain", domain]
    if args.home:
        argv += ["--home", str(Path(args.home).expanduser().resolve())]
    if args.block_outside_reads:
        argv.append("--block-outside-reads")
    if getattr(args, "disable_file_mentions", False):
        argv.append("--disable-file-mentions")
    if getattr(args, "follow_symlink", False):
        argv.append("--follow-symlink")
    argv.append("--apply")
    return " ".join(shlex.quote(a) for a in argv)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("project", nargs="?", default=".", help="the project directory (default: .)")
    parser.add_argument("--target", required=True, choices=("user", "project", "managed"))
    parser.add_argument(
        "--env-var",
        action="append",
        default=[],
        metavar="NAME[:deny|mask[:host,host]]",
        help="a variable to protect in the sandbox (user and managed targets); default mode deny",
    )
    parser.add_argument(
        "--allow-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="a host sandboxed commands may reach (user and managed targets)",
    )
    parser.add_argument(
        "--block-outside-reads",
        action="store_true",
        help="user and managed targets: also set permissions.blockReadsOutsideWorkingDirectories (Claude's file "
        "tools then refuse reads outside the working directories; add one with /add-dir)",
    )
    parser.add_argument(
        "--disable-file-mentions",
        action="store_true",
        help="user target: also set env CLAUDE_CODE_DISABLE_FILE_MENTIONS=1, so @file mentions are not attached "
        "(secret-guard's prompt hook already blocks @-mentions of secret files)",
    )
    parser.add_argument(
        "--follow-symlink",
        action="store_true",
        help="user target: when ~/.claude/settings.json is a symlink (for example into a dotfiles repository), "
        "write through it to the real file after checking its owner, hard links and permissions",
    )
    parser.add_argument("--ref", help="managed target: the 40-character commit SHA to pin the marketplace to")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="show what would be added and write nothing (the default)")
    mode.add_argument("--apply", action="store_true", help="write the changes, after a timestamped backup")
    parser.add_argument("--json", action="store_true", help="print the machine-readable result")
    parser.add_argument(
        "--home",
        help="home directory for user settings (default: your home, or "
        "$CLAUDE_CONFIG_DIR when set and --home is not given)",
    )
    args = parser.parse_args(argv)

    try:
        env_vars = [cat.parse_env_var_spec(s) for s in args.env_var]
        domains = [cat.check_domain(d) for d in args.allow_domain]
    except cat.SpecError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_USAGE
    if args.ref and not re.match(r"^[0-9a-f]{40}$", args.ref):
        sys.stderr.write("error: --ref must be a full 40-character lowercase commit SHA\n")
        return EXIT_USAGE
    if args.target == "project" and (env_vars or domains):
        sys.stderr.write(
            "error: --env-var and --allow-domain belong in user or managed settings "
            "(mask entries are ignored in project settings); use --target user\n"
        )
        return EXIT_USAGE
    if args.ref and args.target != "managed":
        sys.stderr.write("error: --ref applies to --target managed only\n")
        return EXIT_USAGE
    if args.block_outside_reads and args.target == "project":
        sys.stderr.write(
            "error: --block-outside-reads applies to --target user or managed only (a repository can turn it on "
            "for itself by committing the key, but setup does not do that for you)\n"
        )
        return EXIT_USAGE
    if args.disable_file_mentions and args.target != "user":
        sys.stderr.write(
            "error: --disable-file-mentions applies to --target user only (Claude Code ignores the variable in "
            "project and local settings; for an organisation, put it in the managed settings env)\n"
        )
        return EXIT_USAGE
    if args.follow_symlink and args.target != "user":
        sys.stderr.write("error: --follow-symlink applies to --target user only\n")
        return EXIT_USAGE

    if args.target == "managed":
        out = managed_output(env_vars, domains, args.ref, block_outside_reads=args.block_outside_reads)
        if args.json:
            payload = {
                "target": "managed",
                "mode": "print-only",
                "files": [],
                "notes": out["notes"],
                "managed_settings": out["managed_settings"],
            }
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            sys.stdout.write(cat.dump(out["managed_settings"]))
            sys.stderr.write("\n".join("note: " + n for n in out["notes"]) + "\n")
        return EXIT_OK

    project = Path(args.project).expanduser()
    home = Path(args.home).expanduser() if args.home else Path.home()
    notes = list(NOTES_COMMON)
    try:
        if args.target == "project":
            if not project.is_dir():
                sys.stderr.write(f"error: {project} is not a directory\n")
                return EXIT_USAGE
            project = project.resolve()
            found = secret_names(project)
            plans = [
                plan_settings(
                    project / ".claude" / "settings.json",
                    ".claude/settings.json",
                    cat.project_additions(found),
                    project,
                ),
                plan_gitignore(project),
            ]
            notes.append(
                "sandbox.filesystem.denyRead keeps sandboxed commands (scripts, interpreters, build tools) from "
                "reading the project's secret files while the sandbox is on (--target user turns it on). A hard "
                "link to a secret file is not covered by it; secret-guard's hook checks hard links next to the "
                "project's secret files."
            )
            notes.append(
                "Teams: also commit templates/team-repo-snippet.json's keys, then each clone runs: "
                + cat.INSTALL_COMMAND
            )
            notes.append("Sandbox and mask entries belong in each person's user settings: run --target user.")
        else:
            if args.home and not home.is_dir():
                sys.stderr.write(f"error: --home {home} is not a directory\n")
                return EXIT_USAGE
            home = home.resolve()
            config_dir = config_dir_from_env(args.home)
            path = user_settings_path(home, config_dir)
            if config_dir:
                path = Path(os.path.realpath(str(path.parent))) / path.name
            write_root = home if not config_dir else path.parent.parent
            additions = cat.user_additions(
                env_vars,
                domains,
                block_outside_reads=args.block_outside_reads,
                disable_file_mentions=args.disable_file_mentions,
            )
            if args.disable_file_mentions:
                notes.append(
                    "CLAUDE_CODE_DISABLE_FILE_MENTIONS=1: @file mentions are no longer attached to prompts, for any "
                    "file. secret-guard's prompt hook already blocks @-mentions of secret files without it."
                )
            else:
                notes.append(
                    "Optional: --disable-file-mentions turns @file mentions off entirely "
                    "(CLAUDE_CODE_DISABLE_FILE_MENTIONS=1); secret-guard already blocks @-mentions of secret files."
                )
            plans = [plan_user_settings(path, _tilde(path, home), additions, write_root, args.follow_symlink)]
            if args.block_outside_reads:
                notes.append(
                    "blockReadsOutsideWorkingDirectories: Claude's file tools refuse reads outside the working "
                    "directories (add one with /add-dir). It does not stop shell commands; the sandbox and the "
                    "Read deny rules do that."
                )
            else:
                notes.append(
                    "Optional: --block-outside-reads also makes Claude's file tools refuse reads outside the "
                    "working directories (permissions.blockReadsOutsideWorkingDirectories, Claude Code v2.1.257+)."
                )
            if any(e.get("mode") == "mask" for e in env_vars):
                notes.append(
                    "mask needs sandbox.network.tlsTerminate, which is experimental; injectHosts were "
                    "added to network.allowedDomains so the real value can reach them."
                )
            notes.append(
                "Commands inside the sandbox lose access to the denied stores (~/.aws, ~/.kube, ~/.npmrc, "
                "~/.docker/config.json...): log in through a mask entry or run that tool outside Claude."
            )
    except UnsafePath as exc:
        hint = ""
        if (
            args.target == "user"
            and not args.follow_symlink
            and not exc.secret
            and exc.reason.startswith(f"{exc.path} is a symlink")
            and exc.path.endswith("settings.json")
        ):
            hint = FOLLOW_HINT + "\n"
        sys.stderr.write(f"error: {exc.path}: {exc.reason}.\nNothing was read from it and nothing was written.\n{hint}")
        return EXIT_USAGE
    except (SettingsError, MergeRefused) as exc:
        sys.stderr.write(f"error: {exc}\nNothing was written.\n")
        return EXIT_USAGE
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\nNothing was written.\n")
        return EXIT_USAGE

    applied = bool(args.apply)
    if applied:
        changed = [p for p in plans if p.changed]
        written = []
        try:
            problems = [why for why in (check_writable_path(p.path, p.root) for p in changed) if why]
            if problems:
                raise WriteFailed("; ".join(problems))
            for plan in changed:
                plan.backup = write_atomic(
                    plan.path,
                    plan.new,
                    plan.root,
                    verify=plan.verify,
                    before_replace=plan.follow.recheck if plan.follow is not None else None,
                )
                written.append(plan)
        except (WriteFailed, UnsafePath) as exc:
            done = (
                "Already written before the failure: {}.".format(", ".join(str(p.path) for p in written))
                if written
                else "Nothing was written."
            )
            if isinstance(exc, UnsafePath) or "symlink" in str(exc):
                sys.stderr.write(f"error: {exc}\n{done} No partial file or backup was left.\n")
            else:
                sys.stderr.write(
                    f"error: the file could not be written: {exc}\n{done} No partial file or backup was left.\n"
                    "If Claude Code's sandbox blocked the write, run the same command yourself in a terminal:\n"
                    f"  {rerun_command(args, project)}\n"
                )
            return EXIT_USAGE
        if any(p.backup for p in plans):
            notes.append(BACKUP_NOTE)

    if args.json:
        payload = {
            "target": args.target,
            "mode": "apply" if applied else "dry-run",
            "files": [p.to_dict() for p in plans],
            "notes": notes,
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return EXIT_OK

    changed = [p for p in plans if p.changed]
    for plan in plans:
        if plan.follow is not None:
            print(f"following symlink {plan.follow.link} -> {plan.follow.real}")
    for plan in plans:
        if plan.changed:
            sys.stdout.write(plan.preview())
    for plan in plans:
        for warning in plan.warnings:
            print(f"warning: {plan.label}: {warning['message']}")
    if not changed:
        print(
            "Nothing to add: {} already hold{} every rule.".format(
                " and ".join(p.label for p in plans), "" if len(plans) > 1 else "s"
            )
        )
    elif applied:
        for plan in changed:
            through = f" through the symlink {plan.follow.link}" if plan.follow is not None else ""
            print(
                "wrote {}{}{}".format(plan.path, through, f" (backup: {plan.backup})" if plan.backup else " (new file)")
            )
    else:
        print(
            "Dry run: nothing written. Lines starting with + are what --apply would add; existing values are "
            "never shown. Re-run with --apply to write {}.".format(", ".join(p.label for p in changed))
        )
    for note in notes:
        print("note: " + note)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
