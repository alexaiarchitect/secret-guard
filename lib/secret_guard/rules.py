"""How permission rules and .gitignore patterns match, for the audit's probes.

The audit does not ask "is this exact rule present?" -- it asks "would the rules
in force deny a read of `<project>/.env`?". That way `Read(**/.env)` in user
settings or `Read(//**/.env)` in managed settings count for the project too.

Path rules follow https://code.claude.com/docs/en/permissions "How path patterns
match": gitignore syntax; `//` absolute; `~/` home; `/` relative to the settings
source (the project for project and local settings, `~/.claude` for user
settings); `path` or `./path` relative to the current directory. A bare file
name matches at any depth; a single-directory-segment pattern such as
`secrets/**` matches at any depth in deny and ask rules. `./x` is treated as
anchored at the current directory, which is the conservative reading.

Bash rules follow "Wildcard patterns": `*` matches any text including spaces; a
trailing ` *` that is the only wildcard also matches the bare command; `:*` at
the end is the same as ` *`; no `*` means an exact match.

The matchers are deliberately simple and err towards *not* crediting a rule.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import PurePosixPath

_RULE = re.compile(r"^\s*([^()\s]+)\s*(?:\((.*)\))?\s*$", re.S)


def parse_rule(rule: str):
    """`Tool(spec)` -> (tool, spec or None); None when unparseable."""
    match = _RULE.match(rule)
    if not match:
        return None
    return match.group(1), match.group(2)


def _glob_to_regex(pattern: str) -> str:
    """gitignore-style glob -> regex body (no anchors)."""
    out = []
    i = 0
    n = len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern.startswith("**/", i):
                out.append("(?:.*/)?")
                i += 3
                continue
            if pattern.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            end = pattern.find("]", i + 1)
            if end == -1:
                out.append(re.escape(c))
            else:
                body = pattern[i + 1 : end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = end
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def glob_match(pattern: str, relpath: str) -> bool:
    """Match a relative POSIX path, gitignore-style: a match on a parent
    directory covers everything under it."""
    regex = re.compile("^" + _glob_to_regex(pattern) + "$")
    parts = relpath.split("/")
    for end in range(1, len(parts) + 1):
        if regex.match("/".join(parts[:end])):
            return True
    return False


def _relative(path: str, anchor: str):
    path = posixpath.normpath(path)
    anchor = posixpath.normpath(anchor)
    if anchor == "/":
        return path.lstrip("/")
    if path == anchor:
        return ""
    if path.startswith(anchor.rstrip("/") + "/"):
        return path[len(anchor.rstrip("/")) + 1 :]
    return None


def path_rule_matches(spec, scope: str, probe: str, project: str, home: str, source_dir: str = "") -> bool:
    """Would a Read/Edit rule with this specifier (in this scope) match `probe`?

    `probe`, `project` and `home` are absolute POSIX paths. `source_dir` is the
    directory a `/path` rule anchors at for managed settings.
    """
    if spec is None:
        return True  # bare tool name: every path
    spec = spec.strip()
    if spec in ("*", "**", "./**", "//**"):
        return True
    if spec.startswith("!"):
        return False  # negations never add coverage
    any_depth = False
    if spec.startswith("//"):
        anchor, pattern = "/", spec[2:]
    elif spec.startswith("~/"):
        anchor, pattern = home, spec[2:]
    elif spec.startswith("/"):
        if scope in ("project", "local"):
            anchor = project
        elif scope == "user":
            anchor = posixpath.join(home, ".claude")
        else:
            anchor = source_dir or "/nonexistent-anchor"
        pattern = spec[1:]
    elif spec.startswith("./"):
        anchor, pattern = project, spec[2:]
    else:
        anchor, pattern = project, spec
        stripped = pattern.rstrip("/")
        if "/" not in stripped:
            any_depth = True
        elif re.match(r"^[^/*?\[]+/\*\*$", stripped):
            any_depth = True  # single directory segment, deny/ask semantics
    if not pattern:
        return False
    rel = _relative(probe, anchor)
    if rel is None or rel == "":
        return False
    if pattern.endswith("/"):
        pattern = pattern + "**"
    if any_depth:
        parts = rel.split("/")
        return any(glob_match(pattern, "/".join(parts[i:])) for i in range(len(parts)))
    return glob_match(pattern, rel)


def rule_denies_read(rule: str, scope: str, probe: str, project: str, home: str, source_dir: str = "") -> bool:
    parsed = parse_rule(rule)
    if not parsed:
        return False
    tool, spec = parsed
    if tool == "*":
        return True  # every tool removed
    if tool != "Read":
        return False
    return path_rule_matches(spec, scope, probe, project, home, source_dir)


def bash_rule_matches(rule: str, command: str) -> bool:
    """Would this rule match a simple (non-compound) command?"""
    parsed = parse_rule(rule)
    if not parsed:
        return False
    tool, spec = parsed
    if tool == "*":
        return True
    if tool != "Bash":
        return False
    if spec is None:
        return True
    spec = spec.strip()
    if spec in ("*", ""):
        return True
    if re.match(r"^[A-Za-z_]+\s*:", spec) and not spec.endswith(":*"):
        return False  # parameter rule such as run_in_background:true
    if spec.endswith(":*"):
        spec = spec[:-2] + " *"
    if "*" not in spec:
        return command.strip() == spec
    stars = spec.count("*")
    if spec.endswith(" *") and stars == 1:
        prefix = spec[:-2]
        cmd = command.strip()
        return cmd == prefix or cmd.startswith(prefix + " ")
    regex = "^" + ".*".join(re.escape(part) for part in spec.split("*")) + "$"
    return re.match(regex, command.strip(), re.S) is not None


def tool_rule_matches(rule: str, tool_name: str) -> bool:
    """A whole-tool rule, e.g. `WebFetch` or `WebFetch(domain:*)`."""
    parsed = parse_rule(rule)
    if not parsed:
        return False
    tool, spec = parsed
    if tool == "*":
        return True
    if tool != tool_name:
        return False
    if spec is None or spec.strip() in ("*", "domain:*"):
        return True
    return False


def single_slash_rules(rules: list) -> list:
    """Path rules written `/x` (not `//x`), which in user settings mean `~/.claude/x`."""
    out = []
    for rule in rules:
        parsed = parse_rule(rule)
        if not parsed:
            continue
        tool, spec = parsed
        if tool not in ("Read", "Edit", "Write", "Glob", "Grep", "NotebookEdit"):
            continue
        if spec and spec.strip().startswith("/") and not spec.strip().startswith("//"):
            out.append(rule)
    return out


# -- .gitignore --------------------------------------------------------------------


def parse_gitignore(text: str) -> list:
    """Lines -> list of (negated, dir_only, anchored, pattern)."""
    out = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("\\#") or line.startswith("\\!"):
            line = line[1:]
            negated = False
        else:
            negated = line.startswith("!")
            if negated:
                line = line[1:]
        dir_only = line.endswith("/")
        line = line.rstrip("/")
        anchored = "/" in line
        line = line.lstrip("/")
        if line:
            out.append((negated, dir_only, anchored, line))
    return out


def gitignore_ignores(patterns: list, relpath: str) -> bool:
    """Last-match-wins evaluation of one .gitignore for a file path.

    A file inside an ignored directory stays ignored ("It is not possible to
    re-include a file if a parent directory of that file is excluded").
    """
    parts = PurePosixPath(relpath).parts
    for depth in range(1, len(parts) + 1):
        candidate = "/".join(parts[:depth])
        is_dir = depth < len(parts)
        state = None
        for negated, dir_only, anchored, pattern in patterns:
            if dir_only and not is_dir:
                continue
            regex = re.compile("^" + _glob_to_regex(pattern) + "$")
            if anchored:
                hit = bool(regex.match(candidate))
            else:
                hit = bool(regex.match(parts[depth - 1]))
            if hit:
                state = not negated
        if state and is_dir:
            return True
        if depth == len(parts):
            return bool(state)
    return False
