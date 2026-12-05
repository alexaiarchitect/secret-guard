"""Helpers shared by test_audit.py and test_setup.py.

Fixtures live in this directory. The repository's .gitignore ignores `.env`, so
each demo project stores its fake env file as `dot-env.fixture`; `materialise`
copies a fixture into a temporary directory and renames it to `.env` there.
Fixture files that must hold a credential-shaped value carry the placeholder
`__RUNTIME_SECRET__`, replaced at copy time by `runtime_secret()`, so nothing in
the repository matches a provider pattern.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent
ROOT = FIXTURES.parents[2]
AUDIT = ROOT / "skills" / "audit" / "scripts" / "audit.py"
SETUP = ROOT / "skills" / "setup" / "scripts" / "setup.py"
PLACEHOLDER = "__RUNTIME_SECRET__"

#: Variables that would change the audit's result if inherited from the
#: developer's shell.
SCRUBBED_ENV = (
    "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB",
    "CLAUDE_CODE_DISABLE_FILE_MENTIONS",
    "CLAUDE_CONFIG_DIR",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OTEL_LOG_TOOL_CONTENT",
    "OTEL_LOG_TOOL_DETAILS",
    "OTEL_LOG_USER_PROMPTS",
    "OTEL_LOG_ASSISTANT_RESPONSES",
)


def runtime_secret() -> str:
    """An obviously fake value that still has a provider's shape."""
    return "sk" + "_" + "test" + "_" + "DEMOONLY" + "x9Q7" * 6


def materialise(name: str, dest: Path) -> Path:
    target = dest / name
    shutil.copytree(str(FIXTURES / name), str(target))
    env_fixture = target / "dot-env.fixture"
    if env_fixture.exists():
        env_fixture.rename(target / ".env")
    for path in target.rglob("*"):
        if path.is_file() and path.name != ".env":
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if PLACEHOLDER in text:
                path.write_text(text.replace(PLACEHOLDER, runtime_secret()), encoding="utf-8")
    return target


def fake_env_values(name: str) -> list:
    """The values in a fixture's fake env file, so tests can assert they never leak."""
    values = []
    for line in (FIXTURES / name / "dot-env.fixture").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            value = line.split("=", 1)[1].strip().strip('"')
            if len(value) >= 8:
                values.append(value)
    return values


def clean_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run(script: Path, *args, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script)] + [str(a) for a in args],
        capture_output=True,
        text=True,
        env=env or clean_env(),
        timeout=120,
    )


def audit(project, home, managed, *extra) -> subprocess.CompletedProcess:
    return run(AUDIT, project, "--home", home, "--managed-dir", managed, "--no-selftest", *extra)


def setup(project, *extra) -> subprocess.CompletedProcess:
    return run(SETUP, project, *extra)


def snapshot(directory: Path) -> dict:
    """path -> bytes for every file under `directory` (fixtures are tiny)."""
    out = {}
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            with open(str(path), "rb") as fh:
                out[str(path.relative_to(directory))] = fh.read()
    return out
