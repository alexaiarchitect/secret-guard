"""The add-only merge used by setup, and the value-free preview it prints.

Rules (brief, design constraint 7: "Setup only adds deny/ask rules; it never
removes a user's rule or loosens a mode"):

- `permissions.deny` and `permissions.ask`: missing rules are appended; existing
  rules are never removed, reordered or rewritten. `permissions.allow` is never
  touched.
- Strict sandbox booleans (`enabled`, `failIfUnavailable` true;
  `allowUnsandboxedCommands` false) are set when absent or when they hold the
  weaker boolean; a stricter or non-boolean value is left alone, with a warning.
- `sandbox.credentials.files` / `envVars`: entries are appended by `path` /
  `name`; an existing entry for the same credential is left exactly as it is,
  with a warning when its mode is neither `deny` nor `mask`.
- `sandbox.network.allowedDomains` and `sandbox.filesystem.denyRead`: missing entries are appended.
- `sandbox.credentials.preset` is set only when absent (an existing value, `"none"` included, is left alone).
  `tlsTerminate` is added only when absent.
- `permissions.blockReadsOutsideWorkingDirectories` (only when asked for) is
  set to true when absent or false; a non-boolean value is left alone, with a
  warning.
- Every other key, known or unknown, keeps its value and its position.

The preview never prints a value that was already in the file: only key
paths, counts of what is kept, and the entries being added (which come from the
catalogue or the command line). Reading and writing live in `safefs`.
"""

from __future__ import annotations

import copy
import json

from .catalogue import GITIGNORE_HEADER, GITIGNORE_PROBES, PERMISSION_STRICT_BOOLEANS, SANDBOX_STRICT_BOOLEANS
from .rules import gitignore_ignores, parse_gitignore


class MergeRefused(ValueError):
    """The existing file has a shape secret-guard will not modify."""


def _require_object(parent: dict, key: str, where: str) -> dict:
    value = parent.get(key)
    if value is None:
        parent[key] = {}
        return parent[key]
    if not isinstance(value, dict):
        raise MergeRefused(f"{where} is a {type(value).__name__}, not an object; edit it by hand")
    return value


def _require_list(parent: dict, key: str, where: str) -> list:
    value = parent.get(key)
    if value is None:
        parent[key] = []
        return parent[key]
    if not isinstance(value, list):
        raise MergeRefused(f"{where} is a {type(value).__name__}, not a list; edit it by hand")
    return value


def _change(op: str, path: str, value) -> dict:
    return {"op": op, "path": path, "value": copy.deepcopy(value)}


def _append(existing: list, wanted: list, where: str, changes: list) -> None:
    for item in wanted:
        if item not in existing:
            existing.append(copy.deepcopy(item))
            changes.append(_change("add", where, item))


def merge_settings(existing: dict, additions: dict) -> tuple:
    """Return (merged copy, list of changes). `existing` is untouched.

    Each change is `{"op": "add"|"set"|"tighten", "path": ..., "value": ...}`;
    the value always comes from `additions`, never from `existing`.
    """
    if not isinstance(existing, dict):
        raise MergeRefused("the settings file does not hold a JSON object")
    merged = copy.deepcopy(existing)
    changes = []

    perms_add = additions.get("permissions") or {}
    if perms_add:
        perms = _require_object(merged, "permissions", "permissions")
        for kind in ("deny", "ask"):
            if perms_add.get(kind):
                target = _require_list(perms, kind, f"permissions.{kind}")
                _append(target, perms_add[kind], f"permissions.{kind}", changes)
        for key, strict in PERMISSION_STRICT_BOOLEANS:
            if key not in perms_add:
                continue
            if key not in perms:
                perms[key] = strict
                changes.append(_change("set", f"permissions.{key}", strict))
            elif perms[key] is (not strict):
                perms[key] = strict
                changes.append(_change("tighten", f"permissions.{key}", strict))

    sandbox_add = additions.get("sandbox")
    if sandbox_add:
        sandbox = _require_object(merged, "sandbox", "sandbox")
        for key, strict in SANDBOX_STRICT_BOOLEANS:
            if key not in sandbox_add:
                continue
            if key not in sandbox:
                sandbox[key] = strict
                changes.append(_change("set", f"sandbox.{key}", strict))
            elif sandbox[key] is (not strict):
                sandbox[key] = strict
                changes.append(_change("tighten", f"sandbox.{key}", strict))
        net_add = sandbox_add.get("network") or {}
        if net_add:
            network = _require_object(sandbox, "network", "sandbox.network")
            if net_add.get("allowedDomains"):
                domains = _require_list(network, "allowedDomains", "sandbox.network.allowedDomains")
                _append(domains, net_add["allowedDomains"], "sandbox.network.allowedDomains", changes)
            if "tlsTerminate" in net_add and "tlsTerminate" not in network:
                network["tlsTerminate"] = copy.deepcopy(net_add["tlsTerminate"])
                changes.append(_change("set", "sandbox.network.tlsTerminate", net_add["tlsTerminate"]))
        cred_add = sandbox_add.get("credentials") or {}
        if cred_add:
            creds = _require_object(sandbox, "credentials", "sandbox.credentials")
            for key, ident in (("files", "path"), ("envVars", "name")):
                if not cred_add.get(key):
                    continue
                target = _require_list(creds, key, f"sandbox.credentials.{key}")
                present = {e.get(ident) for e in target if isinstance(e, dict)}
                for entry in cred_add[key]:
                    if entry[ident] in present:
                        continue
                    target.append(copy.deepcopy(entry))
                    present.add(entry[ident])
                    changes.append(_change("add", f"sandbox.credentials.{key}", entry))
            if "preset" in cred_add and "preset" not in creds:
                creds["preset"] = cred_add["preset"]
                changes.append(_change("set", "sandbox.credentials.preset", cred_add["preset"]))
        fs_add = sandbox_add.get("filesystem") or {}
        if fs_add.get("denyRead"):
            filesystem = _require_object(sandbox, "filesystem", "sandbox.filesystem")
            deny_read = _require_list(filesystem, "denyRead", "sandbox.filesystem.denyRead")
            _append(deny_read, fs_add["denyRead"], "sandbox.filesystem.denyRead", changes)

    for key, value in additions.items():
        if key in ("permissions", "sandbox"):
            continue
        if key not in merged:
            merged[key] = copy.deepcopy(value)
            changes.append(_change("add", key, value))
        elif isinstance(merged[key], dict) and isinstance(value, dict):
            for sub, subvalue in value.items():
                if sub not in merged[key]:
                    merged[key][sub] = copy.deepcopy(subvalue)
                    changes.append(_change("add", f"{key}.{sub}", subvalue))
    return merged, changes


def conflicts(existing: dict, additions: dict) -> list:
    """Warnings for existing entries setup leaves alone but that may not do what is wanted.

    Names only keys, and credential names or paths that the caller asked for;
    never an existing value.
    """
    warnings = []
    perms = existing.get("permissions") if isinstance(existing, dict) else None
    perms_add = additions.get("permissions") or {}
    if isinstance(perms, dict):
        for key, _strict in PERMISSION_STRICT_BOOLEANS:
            if key in perms_add and key in perms and not isinstance(perms[key], bool):
                warnings.append(
                    {
                        "path": f"permissions.{key}",
                        "message": f"permissions.{key} is not a boolean; the existing value was left as is and may "
                        "not have the effect intended. Set it to true by hand.",
                    }
                )
    sandbox = existing.get("sandbox") if isinstance(existing, dict) else None
    sandbox_add = additions.get("sandbox") or {}
    if isinstance(sandbox, dict) and sandbox_add:
        for key, _strict in SANDBOX_STRICT_BOOLEANS:
            if key in sandbox_add and key in sandbox and not isinstance(sandbox[key], bool):
                warnings.append(
                    {
                        "path": f"sandbox.{key}",
                        "message": f"sandbox.{key} is not a boolean; the existing value was left as is and may not "
                        "have the effect intended. Set it to true or false by hand.",
                    }
                )
        creds = sandbox.get("credentials")
        cred_add = sandbox_add.get("credentials") or {}
        if isinstance(creds, dict):
            for key, ident in (("files", "path"), ("envVars", "name")):
                current = creds.get(key)
                if not isinstance(current, list):
                    continue
                for wanted in cred_add.get(key) or []:
                    for entry in current:
                        if (
                            isinstance(entry, dict)
                            and entry.get(ident) == wanted[ident]
                            and entry.get("mode") not in ("deny", "mask")
                        ):
                            warnings.append(
                                {
                                    "path": f"sandbox.credentials.{key}",
                                    "message": f"an existing entry for {wanted[ident]} has a mode other than deny or "
                                    "mask; it was left as is, so the protection you asked for is not in effect. "
                                    "Fix its mode by hand.",
                                }
                            )
            if "preset" in cred_add and "preset" in creds and creds.get("preset") != cred_add["preset"]:
                warnings.append(
                    {
                        "path": "sandbox.credentials.preset",
                        "message": "sandbox.credentials.preset is already set to another value; it was left as is. "
                        'With "none", sandboxed commands can read saved SSH and cloud logins.',
                    }
                )
    return warnings


def _count_at(existing: dict, path: str):
    node = existing
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return 0
        node = node[part]
    return len(node) if isinstance(node, list) else 0


def _show(value) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=False)


def render_settings_preview(label: str, exists: bool, existing: dict, changes: list, warnings: list) -> str:
    """A structural preview: added entries as `+` lines, existing content as key paths and counts only."""
    out = [f"{label} ({'existing file; its current values are not shown' if exists else 'new file'})"]
    groups = []
    for change in changes:
        if not groups or groups[-1][0] != change["path"]:
            groups.append((change["path"], []))
        groups[-1][1].append(change)
    for path, items in groups:
        op = items[0]["op"]
        if op == "add":
            kept = _count_at(existing, path) if exists else 0
            noun = "entry" if len(items) == 1 else "entries"
            head = f"  {path}: {len(items)} {noun} added"
            if kept:
                head += f", {kept} existing kept"
            out.append(head)
            for item in items:
                out.append("+   " + _show(item["value"]))
        elif op == "set":
            out.append(f"+ {path}: {_show(items[0]['value'])}")
        else:
            out.append(f"+ {path}: {_show(items[0]['value'])} (tightened from the weaker value)")
    for warning in warnings:
        out.append(f"! {warning['message']}")
    if exists:
        touched = {c["path"].split(".")[0] for c in changes}
        others = [k for k in existing if k not in touched]
        if others:
            out.append(f"  {len(others)} other top-level key{'s' if len(others) != 1 else ''} kept unchanged")
    return "\n".join(out) + "\n"


def merge_gitignore(text: str, entries: list) -> tuple:
    """Append the entries the file does not already cover. Returns (new text, added)."""
    patterns = parse_gitignore(text)
    present = {line.strip() for line in text.splitlines()}
    added = []
    for entry in entries:
        if entry in present:
            continue
        probe = GITIGNORE_PROBES.get(entry)
        if probe and gitignore_ignores(patterns, probe):
            continue
        added.append(entry)
    if not added:
        return text, []
    out = text
    if out and not out.endswith("\n"):
        out += "\n"
    if out.strip():
        out += "\n"
    out += GITIGNORE_HEADER + "\n" + "\n".join(added) + "\n"
    return out, added


def render_gitignore_preview(label: str, exists: bool, old_text: str, added: list) -> str:
    """Only the appended lines; existing lines are counted, never shown."""
    if exists:
        kept = len([line for line in old_text.splitlines() if line.strip()])
        head = f"{label} (existing file; {kept} existing line{'s' if kept != 1 else ''} kept, not shown)"
    else:
        head = f"{label} (new file)"
    return "\n".join([head, "+ " + GITIGNORE_HEADER] + ["+ " + a for a in added]) + "\n"


def detect_indent(text: str):
    """The indent unit the file already uses, so a rewrite keeps its style."""
    for line in text.splitlines()[1:]:
        stripped = line.lstrip(" \t")
        if stripped and len(stripped) != len(line):
            lead = line[: len(line) - len(stripped)]
            return "\t" if lead.startswith("\t") else len(lead)
    return 2


def dump_settings(data: dict, like_text: str = "") -> str:
    """Serialise strictly: NaN or Infinity raises instead of producing invalid JSON."""
    indent = detect_indent(like_text) if like_text else 2
    return json.dumps(data, indent=indent, ensure_ascii=False, allow_nan=False) + "\n"
