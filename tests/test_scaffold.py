"""Structural checks on the plugin scaffold that must keep holding as features land.

Standard library only, Python 3.9+ (no tomllib).
"""

import fnmatch
import json
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_JSON = ROOT / ".claude-plugin" / "plugin.json"
MARKETPLACE_JSON = ROOT / ".claude-plugin" / "marketplace.json"
HOOKS_JSON = ROOT / "hooks" / "hooks.json"
PYPROJECT = ROOT / "pyproject.toml"

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache", "node_modules"}

# File names that hold private keys or local secrets and must never be in the tree.
FORBIDDEN_NAMES = [
    ".env",
    "id_rsa",
    "id_rsa.*",
    "id_dsa",
    "id_dsa.*",
    "id_ecdsa",
    "id_ecdsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    ".netrc",
    ".git-credentials",
]
# Public halves of key pairs are not secrets.
ALLOWED_NAMES = ["*.pub"]


def _load(path):
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _pyproject_field(name):
    """Read a top-level string field of the [project] table with a regex."""
    text = PYPROJECT.read_text(encoding="utf-8")
    section = re.search(r"^\[project\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    assert section, "pyproject.toml has no [project] table"
    match = re.search(r"^" + re.escape(name) + r'\s*=\s*"([^"]*)"', section.group(1), re.M)
    assert match, "pyproject.toml [project] has no " + name
    return match.group(1)


def _walk_files():
    stack = [ROOT]
    while stack:
        directory = stack.pop()
        for entry in directory.iterdir():
            if entry.is_dir() and not entry.is_symlink():
                if entry.name not in SKIP_DIRS:
                    stack.append(entry)
            else:
                yield entry


def test_manifests_parse():
    assert isinstance(_load(PLUGIN_JSON), dict)
    assert isinstance(_load(MARKETPLACE_JSON), dict)


def test_names_and_versions_agree():
    manifest = _load(PLUGIN_JSON)
    marketplace = _load(MARKETPLACE_JSON)
    entries = marketplace["plugins"]
    assert len(entries) == 1
    entry = entries[0]

    assert manifest["name"] == "secret-guard"
    assert entry["name"] == manifest["name"]
    assert entry["source"] == "./"
    assert _pyproject_field("name") == manifest["name"]

    version = manifest["version"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    assert _pyproject_field("version") == version
    if "version" in entry:
        assert entry["version"] == version


def test_hooks_json_has_wrapper():
    data = _load(HOOKS_JSON)
    assert isinstance(data, dict)
    assert "hooks" in data
    assert isinstance(data["hooks"], dict)


def test_no_bin_directory():
    # claude.ai and Cowork refuse to install a plugin with a top-level bin/.
    assert not (ROOT / "bin").exists()


def test_no_secret_files_in_tree():
    offenders = []
    for path in _walk_files():
        name = path.name
        if any(fnmatch.fnmatch(name, pattern) for pattern in ALLOWED_NAMES):
            continue
        if any(fnmatch.fnmatch(name, pattern) for pattern in FORBIDDEN_NAMES):
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


def test_icon_is_square_png_in_range():
    manifest = _load(PLUGIN_JSON)
    icon = (ROOT / manifest["icon"]).resolve()
    assert icon.is_file()
    assert ROOT in icon.parents
    with icon.open("rb") as fh:
        head = fh.read(33)
    assert head[:8] == b"\x89PNG\r\n\x1a\n"
    length, chunk_type = struct.unpack(">I4s", head[8:16])
    assert chunk_type == b"IHDR" and length == 13
    width, height = struct.unpack(">II", head[16:24])
    assert width == height
    assert 512 <= width <= 2048
