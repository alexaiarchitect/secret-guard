"""Locate and load Claude Code settings files, read-only.

Four scopes, highest precedence first (https://code.claude.com/docs/en/settings,
"Settings precedence, highest first: managed settings, command line, project
local, shared project, user"):

- managed: `managed-settings.json` plus every `*.json` in `managed-settings.d/`
  in alphabetical order, in the per-OS system directory
  (https://code.claude.com/docs/en/managed-settings). MDM profiles and
  server-managed settings are not files on disk and are not visible here.
- local:   `<project>/.claude/settings.local.json`
- project: `<project>/.claude/settings.json`
- user:    `~/.claude/settings.json`, or `$CLAUDE_CONFIG_DIR/settings.json`

Home, project and managed locations are injectable so tests never touch the
real machine. Nothing here follows a path into a secret store.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .safefs import UnsafePath, read_text

SCOPE_ORDER = ("managed", "local", "project", "user")


def managed_dir_for(platform: str = sys.platform) -> Path:
    if platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if platform.startswith("win"):
        return Path("C:/Program Files/ClaudeCode")
    return Path("/etc/claude-code")


@dataclass
class Source:
    """One settings document (or the merged managed documents)."""

    scope: str
    path: Path
    exists: bool = False
    data: dict = field(default_factory=dict)
    error: str = ""
    files: list = field(default_factory=list)
    #: (path, reason, secret) for files refused as symlinks to secrets or out of place; never read.
    unsafe: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.exists and not self.error


class SettingsError(ValueError):
    """A settings file that exists but cannot be used as a JSON object."""


def _reject_constant(name: str):
    raise SettingsError(f"holds {name}, which is not valid JSON for Claude Code")


def _strict_float(text: str) -> float:
    import math

    value = float(text)
    if not math.isfinite(value):
        raise SettingsError("holds a number too large for JSON (it would be written as Infinity)")
    return value


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise SettingsError("holds the same key twice in one object; secret-guard will not guess which one counts")
        out[key] = value
    return out


def _check_strings(value) -> None:
    """Refuse lone surrogates, which cannot be written back as UTF-8."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                raise SettingsError("holds a string that is not valid Unicode (a lone surrogate)") from None


def parse_settings_text(text: str, label) -> dict:
    """Strict parse of settings text; raise `SettingsError` with `label` for anything Claude Code would reject."""
    if not text.strip():
        return {}
    try:
        data = json.loads(
            text, parse_constant=_reject_constant, parse_float=_strict_float, object_pairs_hook=_no_duplicates
        )
    except SettingsError as exc:
        raise SettingsError(f"{label} {exc}") from None
    except ValueError as exc:
        hint = ""
        if "//" in text or "/*" in text:
            hint = " (comments are not valid JSON; secret-guard will not rewrite this file)"
        raise SettingsError(f"{label} is not valid JSON: {exc}{hint}") from None
    if not isinstance(data, dict):
        raise SettingsError(f"{label} does not hold a JSON object")
    try:
        _check_strings(data)
    except SettingsError as exc:
        raise SettingsError(f"{label} {exc}") from None
    return data


def load_json_object(path: Path, base=None) -> dict:
    """Parse a settings file under `base` strictly; raise `SettingsError` or `UnsafePath`."""
    path = Path(path)
    try:
        text = read_text(path, base if base is not None else path.parent, strict=True)
    except ValueError as exc:
        if isinstance(exc, SettingsError):
            raise
        raise SettingsError(str(exc)) from None
    return parse_settings_text(text, path)


def deep_merge(base: dict, extra: dict) -> dict:
    """Objects merge recursively, lists concatenate without duplicates, scalars override."""
    out = dict(base)
    for key, value in extra.items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = deep_merge(out[key], value)
        elif key in out and isinstance(out[key], list) and isinstance(value, list):
            merged = list(out[key])
            for item in value:
                if item not in merged:
                    merged.append(item)
            out[key] = merged
        else:
            out[key] = value
    return out


def _load_one(scope: str, path: Path, base=None) -> Source:
    source = Source(scope=scope, path=path)
    if not os.path.lexists(str(path)):
        return source
    try:
        source.data = load_json_object(path, base=base)
    except UnsafePath as exc:
        source.unsafe.append((str(path), exc.reason, exc.secret))
        return source
    except FileNotFoundError:
        return source  # a dangling symlink inside base: nothing to read
    except (SettingsError, OSError, ValueError) as exc:
        source.error = str(exc)
    source.exists = True
    source.files = [path]
    return source


def user_settings_path(home: Path, config_dir=None) -> Path:
    if config_dir:
        return Path(config_dir) / "settings.json"
    return home / ".claude" / "settings.json"


def load_managed(directory: Path) -> Source:
    source = Source(scope="managed", path=directory / "managed-settings.json")
    documents = []
    main = directory / "managed-settings.json"
    if os.path.lexists(str(main)):
        documents.append(main)
    dropins = directory / "managed-settings.d"
    if dropins.is_dir() and not dropins.is_symlink():
        for child in sorted(dropins.iterdir(), key=lambda p: p.name):
            if child.name.startswith(".") or child.suffix != ".json" or child.is_dir():
                continue
            documents.append(child)
    if not documents:
        return source
    merged = {}
    errors = []
    readable = []
    for doc in documents:
        try:
            merged = deep_merge(merged, load_json_object(doc, base=directory))
            readable.append(doc)
        except UnsafePath as exc:
            source.unsafe.append((str(doc), exc.reason, exc.secret))
        except FileNotFoundError:
            continue
        except (SettingsError, OSError, ValueError) as exc:
            errors.append(str(exc))
            readable.append(doc)
    source.files = readable
    source.exists = bool(readable)
    source.data = merged
    source.error = "; ".join(errors)
    return source


@dataclass
class SettingsView:
    """Every settings source the audit considers, by scope."""

    project: Path
    home: Path
    sources: dict

    def get(self, scope: str) -> Source:
        return self.sources[scope]

    def ordered(self) -> list:
        return [self.sources[s] for s in SCOPE_ORDER]

    def present(self) -> list:
        return [s for s in self.ordered() if s.exists and not s.error]

    def errors(self) -> list:
        return [s for s in self.ordered() if s.error]

    def unsafe(self) -> list:
        """(scope, path, reason, secret) for settings files refused without being read."""
        return [(s.scope,) + tuple(u) for s in self.ordered() for u in s.unsafe]


def load_all(project: Path, home: Path, managed_dir=None, config_dir=None) -> SettingsView:
    """Load all four scopes. `managed_dir=None` means the real system directory."""
    project = Path(project)
    home = Path(home)
    mdir = Path(managed_dir) if managed_dir is not None else managed_dir_for()
    sources = {
        "managed": load_managed(mdir),
        "local": _load_one("local", project / ".claude" / "settings.local.json", base=project),
        "project": _load_one("project", project / ".claude" / "settings.json", base=project),
        "user": _load_one(
            "user", user_settings_path(home, config_dir), base=user_settings_path(home, config_dir).parent
        ),
    }
    return SettingsView(project=project, home=home, sources=sources)


def config_dir_from_env(explicit_home) -> str:
    """`$CLAUDE_CONFIG_DIR`, unless the caller injected a home directory."""
    if explicit_home:
        return ""
    return os.environ.get("CLAUDE_CONFIG_DIR", "")


def nested(data: dict, *keys, default=None):
    """`data[k1][k2]...`, or `default` when any level is missing or not an object."""
    current = data
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return default
        current = current[key]
    return current


def rule_list(data: dict, kind: str) -> list:
    rules = nested(data, "permissions", kind, default=[])
    if not isinstance(rules, list):
        return []
    return [r for r in rules if isinstance(r, str)]
