"""Recognise secret *paths* and credential-shaped *values* without revealing them.

`is_secret_path` decides which files the audit must never open: `.env` files
and their `.env.*`, `.env_*`, `.env-*` variants (templates such as
`.env.example` excepted), private keys, `.htpasswd`, anything under a top-level
`secrets/` or `.secrets/` directory, and the home credential stores. Reading
goes through `safefs`, which applies it to both the given path and the path a
symlink resolves to; `read_text_safe` is a thin wrapper kept for callers.

`looks_like_credential` classifies a value by its shape, in memory. Callers
report only `describe(value)` -- "looks like a credential (N chars)" -- never the
value or any part of it.
"""

from __future__ import annotations

import math
import os
import re
from pathlib import Path

#: `.env.example` and friends hold names and placeholders, not values.
ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")

#: Home-relative credential stores; never opened, only tested for existence.
HOME_SECRET_DIRS = (
    ".aws",
    ".ssh",
    ".kube",
    ".azure",
    ".config/gcloud",
    ".gnupg",
    ".docker",
    ".config/op",
    ".password-store",
)
HOME_SECRET_FILES = (
    ".netrc",
    ".npmrc",
    ".git-credentials",
    ".pypirc",
    ".vault-token",
    ".pgpass",
    ".my.cnf",
    ".htpasswd",
)
#: Files identified by their last two path segments.
HOME_SECRET_PAIRS = (
    ("gh", "hosts.yml"),
    (".cargo", "credentials.toml"),
    (".cargo", "credentials"),
    (".terraform.d", "credentials.tfrc.json"),
    (".claude", ".credentials.json"),
)
#: Absolute directories where container runtimes mount secrets (Docker, Kubernetes).
RUNTIME_SECRET_DIRS = ("/run/secrets/", "/var/run/secrets/")
#: Top-level directories (relative to a project) whose contents are secret.
SECRET_TOP_DIRS = ("secrets", ".secrets")

PRIVATE_KEY_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")


def is_env_file(name: str) -> bool:
    """Case-insensitive: `.ENV` is the same file as `.env` on macOS and Windows, and a secret everywhere."""
    name = name.lower()
    if name == ".env":
        return True
    if name.startswith((".env.", ".env_", ".env-")) or name.endswith(".env"):
        return not name.endswith(ENV_TEMPLATE_SUFFIXES)
    return name == ".envrc"


def is_secret_path(path, base=None) -> bool:
    """True for any file secret-guard treats as holding a secret value.

    Directory names (`secrets/`, `.aws/`, ...) are matched on the part of the
    path below `base` when it is given, so a project that happens to live under
    a folder called `secrets` can still have its settings read.
    """
    p = Path(path)
    name = p.name.lower()
    if is_env_file(name):
        return True
    if name.endswith(PRIVATE_KEY_SUFFIXES):
        return True
    if (
        name.startswith("id_rsa")
        or name.startswith("id_ed25519")
        or name.startswith("id_ecdsa")
        or name.startswith("id_dsa")
    ) and not name.endswith(".pub"):
        return True
    if name in HOME_SECRET_FILES or name.endswith(".tfvars"):
        return True
    if p.is_absolute():
        lowered = p.as_posix().lower()
        if any(lowered.startswith(prefix) for prefix in RUNTIME_SECRET_DIRS):
            return True
    parts = p.parts
    if base is not None:
        try:
            parts = p.relative_to(Path(base)).parts
        except ValueError:
            parts = p.parts
    # Names are compared case-insensitively: on a case-insensitive filesystem `Secrets/` is `secrets/`, and a
    # false positive here only means a file is not read.
    parts = tuple(part.lower() for part in parts)
    if len(parts) > 1 and parts[0] in SECRET_TOP_DIRS:
        return True
    if len(parts) > 1 and tuple(parts[-2:]) in HOME_SECRET_PAIRS:
        return True
    for store in HOME_SECRET_DIRS:
        segs = tuple(store.split("/"))
        for i in range(len(parts) - len(segs)):
            if parts[i : i + len(segs)] == segs:
                return True
    return False


class SecretPathRefused(PermissionError):
    """Raised instead of opening a file that holds secret values."""


def read_text_safe(path, base=None, limit: int = 2 * 1024 * 1024, strict: bool = False) -> str:
    """Read a non-secret text file that must stay inside `base` (default: its own directory).

    Delegates to `safefs.read_text`, which refuses secret names, symlinks to
    secrets or out of `base`, hard links and non-regular files.
    """
    from . import safefs

    p = Path(path)
    return safefs.read_text(p, base if base is not None else p.parent, strict=strict, limit=limit)


# -- value shapes ----------------------------------------------------------------

#: Provider prefixes and formats with a very low false-positive rate. Patterns
#: are assembled from parts so this file never contains a matching literal.
_KNOWN = [
    r"sk-ant-[A-Za-z0-9_\-]{8,}",
    r"\bsk-[A-Za-z0-9_\-]{20,}",
    r"\b[sr]k_(?:live|test)_[A-Za-z0-9_]{8,}",
    r"\bgh[pousr]_[A-Za-z0-9]{20,}",
    r"\bgithub_pat_[A-Za-z0-9_]{20,}",
    r"\bxox[abposr]-[A-Za-z0-9-]{10,}",
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    r"\bAIza[0-9A-Za-z_\-]{30,}",
    r"\bglpat-[A-Za-z0-9_\-]{16,}",
    r"\bnpm_[A-Za-z0-9]{30,}",
    r"-----BEGIN [A-Z ]*PRIVATE" + r" KEY-----",
    r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
    r"[a-z][a-z0-9+.\-]*://[^\s:/@]+:[^\s@/]{3,}@",
]
KNOWN_SHAPES = re.compile("|".join(f"(?:{p})" for p in _KNOWN))

SECRETISH_NAME = re.compile(
    r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH)"
)

#: References name where a value comes from; they are not the value. Applied in
#: order. `${VAR:-default}` keeps its default, which is still checked.
_TEMPLATE = re.compile(r"\$?\{\{.*?\}\}")  # {{ ... }}, ${{ secrets.X }}
_COMMAND = re.compile(r"\$\((?:[^()]|\([^()]*\))*\)|\$\(.*$")  # $(...), also cut off at a word boundary
_BACKTICK = re.compile(r"`[^`]*`?")  # `cmd`, for a value (in prose, only right after = or :)
_BACKTICK_AFTER_ASSIGN = re.compile(r"(?<=[=:])(\s*)`[^`]*`?")
_DEFAULTED = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=]([^}]*)\}")
_VARIABLE = re.compile(r"\$\{[^}]*\}?|\$[A-Za-z_][A-Za-z0-9_]*")
_SECRET_REF = re.compile(r"\bop://\S+")  # 1Password secret reference
_PLACEHOLDER = re.compile(
    r"(?i)^(<[^>]*>|x{3,}.*|\*{3,}|\.{3,}|changeme|change[-_]me|replace[-_]?me|your[-_].*|replace[-_].*|"
    r"example.*|dummy|placeholder|todo|none|null|true|false|redacted|\[redacted\])$"
)


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = float(len(text))
    return -sum((n / total) * math.log(n / total, 2) for n in counts.values())


def strip_references(value: str, marker: str = "", prose: bool = False) -> str:
    """Replace references with `marker`, keeping only literal text.

    References: `$(...)` and backtick command substitutions, `{{ ... }}` and
    `${{ ... }}` templates, `${VAR}`, `$VAR`, `op://...` secret references.
    `${VAR:-default}` (and `-`, `:=`, `=`) is replaced by its default, which
    is literal text and is still judged. In `prose` (CLAUDE.md), backticks are
    Markdown code spans, so only a backtick span right after `=` or `:` counts
    as a command substitution.
    """
    out = _TEMPLATE.sub(marker, value)
    out = _COMMAND.sub(marker, out)
    if prose:
        out = _BACKTICK_AFTER_ASSIGN.sub(lambda m: m.group(1) + marker, out)
    else:
        out = _BACKTICK.sub(marker, out)
    out = _DEFAULTED.sub(lambda m: m.group(1), out)
    out = _VARIABLE.sub(marker, out)
    return _SECRET_REF.sub(marker, out)


def looks_like_credential(value, name: str = "") -> bool:
    """Shape-only judgement; never logs or returns any part of `value`."""
    if not isinstance(value, str):
        return False
    literal = strip_references(value).strip()
    if not literal:
        return False
    if KNOWN_SHAPES.search(literal):
        return True
    if _PLACEHOLDER.match(literal):
        return False
    if name and SECRETISH_NAME.search(name) and len(literal) >= 8 and " " not in literal:
        return True
    token = literal
    if len(token) < 24 or re.search(r"\s", token):
        return False
    if not re.match(r"^[A-Za-z0-9+/=_\-.~]+$", token):
        return False
    if "/" in token and token.count("/") > 2:
        return False  # a path
    if re.match(r"^[0-9a-f]{40}$", token) or re.match(r"^[0-9a-f]{64}$", token):
        return False  # a git or content hash
    if not (re.search(r"[A-Za-z]", token) and re.search(r"[0-9]", token)):
        return False
    return _entropy(token) >= 3.7


def describe(value) -> str:
    """The only thing ever reported about a suspicious value."""
    length = len(value) if isinstance(value, str) else 0
    return f"looks like a credential ({length} chars)"


#: `NAME=value`, `NAME: value`, `"NAME": "value"` inside prose.
_ASSIGNMENT = re.compile(r"""["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*[:=]\s*["']?([^\s"'`,;]+)""")


def scan_text(text: str) -> list:
    """Credential-shaped values in free text: list of (line_number, length, name).

    Used on `CLAUDE.md`. Only known provider shapes and assignments to
    secret-sounding names count; generic high-entropy tokens in prose (hashes,
    ids) are too noisy to report.
    """
    hits = []
    for number, line in enumerate(text.splitlines(), start=1):
        found = False
        for match in KNOWN_SHAPES.finditer(line):
            hits.append((number, len(match.group(0)), ""))
            found = True
        if found:
            continue
        # References become a placeholder token, so the assignment regex sees no value there and
        # cannot run on into the next assignment on the line.
        for match in _ASSIGNMENT.finditer(strip_references(line, marker="<ref>", prose=True)):
            name, value = match.group(1), match.group(2)
            if SECRETISH_NAME.search(name) and looks_like_credential(value, name):
                hits.append((number, len(value), name))
    return hits


#: Folders a scan for secret-named files does not enter (dependencies, caches, git internals; `secrets/` is reported
#: as a whole instead).
SCAN_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "secrets",
}


def secret_names(project: Path, max_depth: int = 4, cap: int = 30) -> list:
    """Relative names of secret-looking files under `project` (a top-level `secrets/` or `.secrets/` folder as
    `secrets/`); never opened, links not followed, at most `cap` names."""
    found = []
    project = Path(project)
    base_depth = len(project.parts)
    for root, dirs, files in os.walk(str(project), followlinks=False):
        depth = len(Path(root).parts) - base_depth
        if root == str(project):
            found.extend(d + "/" for d in dirs if d.lower() in ("secrets", ".secrets"))
        dirs[:] = [d for d in dirs if d.lower() not in SCAN_SKIP_DIRS and depth < max_depth]
        for name in files:
            rel = os.path.relpath(os.path.join(root, name), str(project))
            if is_secret_path(rel):
                found.append(rel)
        if len(found) >= cap:
            break
    return sorted(found)[:cap]
