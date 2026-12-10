"""Tests for the secret-guard hooks (hooks/*.sh).

Runs the case tables (tests/hook_cases/*.tsv) through tests/run_hook_cases.sh under each parser mode, plus direct
checks: fail-closed input handling, the never-print rule, hooks.json structure, script hygiene and latency.
Standard library only, Python 3.9+.
"""

import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOKS = ROOT / "hooks"
PATTERNS_DIR = HOOKS / "patterns"
RUNNER = ROOT / "tests" / "run_hook_cases.sh"
CASES = ROOT / "tests" / "hook_cases"
BASH = "/bin/bash" if Path("/bin/bash").exists() else shutil.which("bash")
GUARDS = ["pre-tool-use.sh", "post-tool-use.sh", "user-prompt-submit.sh"]
EVENT_OF = {
    "pre-tool-use.sh": "PreToolUse",
    "post-tool-use.sh": "PostToolUse",
    "user-prompt-submit.sh": "UserPromptSubmit",
}

# Fake values assembled at run time so no file in the repository matches a provider pattern.
F4 = "FAKE"
FAKE_GHP = "gh" + "p_" + F4 * 8 + "0000"
FAKE_AKIA = "AK" + "IA" + F4 * 3 + "1234"
FAKE_ENV_VALUE = "sk_" + "test_DEMO_ONLY_" + F4 * 4 + "abc123"


def _restricted_path(tmp, hide):
    """A PATH of symlinks to everything on PATH except the names in hide."""
    bindir = Path(tmp) / ("bin-" + "-".join(sorted(hide)) if hide else "bin")
    bindir.mkdir(exist_ok=True)
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = Path(d)
        if not p.is_dir():
            continue
        try:
            entries = list(p.iterdir())
        except OSError:
            continue
        for e in entries:
            name = e.name
            if name in hide or any(name.startswith(h + ".") for h in hide if h.startswith("python")):
                continue
            target = bindir / name
            if not target.exists() and not target.is_symlink():
                try:
                    target.symlink_to(e)
                except OSError:
                    pass
    return str(bindir)


def run_hook(script, payload, env_extra=None, path=None, cwd=None, raw=None):
    env = dict(os.environ)
    env["CLAUDE_PLUGIN_ROOT"] = str(ROOT)
    if path is not None:
        env["PATH"] = path
    if env_extra:
        env.update(env_extra)
    data = raw if raw is not None else json.dumps(payload).encode()
    return subprocess.run(
        [BASH, str(HOOKS / script)], input=data, capture_output=True, env=env, cwd=cwd or str(ROOT), timeout=30
    )


def pre(tool, tool_input, cwd="/tmp", **kw):
    return run_hook(
        "pre-tool-use.sh",
        {"hook_event_name": "PreToolUse", "cwd": cwd, "tool_name": tool, "tool_input": tool_input},
        **kw,
    )


def decision(proc):
    if proc.returncode == 2:
        return "exit2"
    assert proc.returncode == 0, proc.stderr
    if not proc.stdout.strip():
        return "pass"
    out = json.loads(proc.stdout)
    hso = out.get("hookSpecificOutput", {})
    if "permissionDecision" in hso:
        return hso["permissionDecision"]
    if out.get("decision") == "block":
        return "block"
    if "updatedToolOutput" in hso:
        return "redact"
    if "updatedInput" in hso:
        return "rewrite"
    return "pass"


def fails_closed(script, proc):
    """PreToolUse and PostToolUse block a failure with exit 2. UserPromptSubmit never relies on exit 2 (for a plugin's
    UserPromptSubmit hook, exit 2 with blank stdout and "No such file" on stderr is a non-blocking error): it prints a
    block decision on stdout and exits 0."""
    if script != "user-prompt-submit.sh":
        return proc.returncode == 2
    if proc.returncode != 0 or not proc.stdout.strip():
        return False
    out = json.loads(proc.stdout)
    return out.get("decision") == "block" and "fail closed" in out.get("reason", "")


# ------------------------------------------------------------------ case tables under each parser mode


def _mode_available(mode):
    if mode == "jq":
        return shutil.which("jq") is not None
    if mode == "python":
        return shutil.which("python3") is not None
    return True


@pytest.mark.parametrize("mode", ["jq", "python", "none"])
def test_case_tables(mode):
    if not _mode_available(mode):
        pytest.skip(f"{mode} is not installed")
    proc = subprocess.run(
        [BASH, str(RUNNER), "--parser", mode, "--bash", BASH], capture_output=True, text=True, timeout=900
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _rows(table):
    rows = []
    for line in (CASES / (table + ".tsv")).read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#") or line.startswith("id\t"):
            continue
        rows.append(line.split("\t"))
    return rows


def test_table_sizes_and_shape():
    sizes = {t: len(_rows(t)) for t in ("must_block", "must_pass", "known_gaps")}
    assert sizes["must_block"] >= 80
    assert sizes["must_pass"] >= 120
    # 0.4.0 closed 21 of the 25 rows of 0.3.0 and added 5 residuals
    assert sizes["known_gaps"] >= 5
    ids = []
    for t in sizes:
        for row in _rows(t):
            # a sixth column, when present, is a Bash call run first in the same session (cross-call rows)
            assert len(row) in (5, 6), row
            assert row[1] in ("PreToolUse", "PostToolUse", "UserPromptSubmit", "PreSkillShellCommand"), row
            if row[1] != "UserPromptSubmit":
                json.loads(re.sub(r"@@[A-Z]+@@", "X", row[3]))
            if len(row) == 6:
                assert t != "known_gaps", row
                assert set(json.loads(row[5])) == {"command"}, row
            ids.append(row[0])
    assert len(ids) == len(set(ids)), "duplicate case ids"


# ------------------------------------------------------------------ fail closed


@pytest.mark.parametrize("script", GUARDS)
def test_invalid_json_blocks(script):
    proc = run_hook(script, None, raw=b"{not json")
    assert fails_closed(script, proc)


@pytest.mark.parametrize("script", GUARDS)
def test_empty_stdin_blocks(script):
    proc = run_hook(script, None, raw=b"")
    assert fails_closed(script, proc)


@pytest.mark.parametrize("script", GUARDS)
def test_non_object_json_blocks(script):
    proc = run_hook(script, None, raw=b'["a"]')
    assert fails_closed(script, proc)


@pytest.mark.parametrize("script", GUARDS)
def test_no_parser_blocks_with_install_hint(script, tmp_path):
    path = _restricted_path(tmp_path, {"jq", "python3", "python"})
    payload = {
        "hook_event_name": EVENT_OF[script],
        "cwd": "/tmp",
        "tool_name": "Bash",
        "tool_input": {"command": "npm test"},
        "prompt": "hello",
    }
    proc = run_hook(script, payload, path=path)
    assert fails_closed(script, proc)
    assert b"install jq" in proc.stderr and b"python3" in proc.stderr
    if script == "user-prompt-submit.sh":
        assert "install jq" in json.loads(proc.stdout)["reason"]


# ------------------------------------------------------------------ never print values


def test_must_block_outputs_never_contain_fake_values(tmp_path):
    """The runner checks every fake value against every hook's stdout and stderr; run it on must_block alone."""
    proc = subprocess.run(
        [BASH, str(RUNNER), "--table", "must_block", "--bash", BASH], capture_output=True, text=True, timeout=600
    )
    assert "contains the fake" not in proc.stdout
    assert proc.returncode == 0, proc.stdout


def test_redaction_shape_and_no_value():
    payload = {
        "hook_event_name": "PostToolUse",
        "cwd": "/tmp",
        "tool_name": "Bash",
        "tool_input": {"command": "cat cfg"},
        "tool_response": {
            "stdout": "a " + FAKE_GHP + " b\n",
            "stderr": "k=" + FAKE_AKIA,
            "interrupted": False,
            "isImage": False,
            "extra": 1,
        },
    }
    proc = run_hook("post-tool-use.sh", payload)
    assert proc.returncode == 0
    assert FAKE_GHP.encode() not in proc.stdout and FAKE_AKIA.encode() not in proc.stdout
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    upd = out["updatedToolOutput"]
    assert set(upd) >= {"stdout", "stderr", "interrupted", "isImage"} and upd["extra"] == 1
    assert upd["stdout"] == f"a [REDACTED:github-token:{len(FAKE_GHP)} chars] b\n"
    assert "[REDACTED:aws-access-key-id:20 chars]" in upd["stderr"]
    assert "rotate" in out["additionalContext"]


def test_written_file_scan_names_line_not_value(tmp_path):
    f = tmp_path / "src" / "config.py"
    f.parent.mkdir()
    f.write_text(f"import os\n\nTOKEN = '{FAKE_GHP}'\n")
    proc = run_hook(
        "post-tool-use.sh",
        {
            "hook_event_name": "PostToolUse",
            "cwd": str(tmp_path),
            "tool_name": "Write",
            "tool_input": {"file_path": str(f), "content": "x"},
            "tool_response": {"filePath": str(f)},
        },
    )
    out = json.loads(proc.stdout)
    assert out["decision"] == "block"
    assert "line 3: github-token" in out["reason"]
    assert FAKE_GHP not in out["reason"]


def test_prompt_modes():
    payload = {"hook_event_name": "UserPromptSubmit", "cwd": "/tmp", "prompt": "token " + FAKE_GHP}
    blocked = run_hook("user-prompt-submit.sh", payload)
    out = json.loads(blocked.stdout)
    assert out["decision"] == "block"
    assert out["hookSpecificOutput"]["suppressOriginalPrompt"] is True
    assert FAKE_GHP not in blocked.stdout.decode()
    warn = run_hook("user-prompt-submit.sh", payload, env_extra={"CLAUDE_PLUGIN_OPTION_PROMPT_CHECK": "warn"})
    wout = json.loads(warn.stdout)
    assert "decision" not in wout
    assert "github-token" in wout["hookSpecificOutput"]["additionalContext"]
    assert FAKE_GHP not in warn.stdout.decode()
    off = run_hook("user-prompt-submit.sh", payload, env_extra={"CLAUDE_PLUGIN_OPTION_PROMPT_CHECK": "off"})
    assert off.returncode == 0 and off.stdout == b""


# ------------------------------------------------------------------ options


@pytest.mark.parametrize(
    "encoding",
    [
        '["config/credentials.yml","*.p12"]',
        "config/credentials.yml\n*.p12",
        "config/credentials.yml, *.p12",
    ],
)
def test_extra_blocked_paths_encodings(encoding):
    env = {"CLAUDE_PLUGIN_OPTION_EXTRA_BLOCKED_PATHS": encoding}
    assert decision(pre("Read", {"file_path": "/p/config/credentials.yml"}, env_extra=env)) == "deny"
    assert decision(pre("Bash", {"command": "cat certs/client.p12"}, env_extra=env)) == "deny"
    assert decision(pre("Read", {"file_path": "/p/config/app.yml"}, env_extra=env)) == "pass"


@pytest.mark.parametrize("encoding", ['["fixtures/fake.env"]', "fixtures/fake.env", "fixtures/fake.env,x"])
def test_allowed_paths_encodings(encoding):
    env = {"CLAUDE_PLUGIN_OPTION_ALLOWED_PATHS": encoding}
    assert decision(pre("Read", {"file_path": "/p/tests/fixtures/fake.env"}, env_extra=env)) == "pass"
    assert decision(pre("Read", {"file_path": "/p/tests/fixtures/fake.env"})) == "deny"
    assert decision(pre("Read", {"file_path": "/p/.env"}, env_extra=env)) == "deny"


def test_deny_reason_offers_safe_alternative():
    proc = pre("Bash", {"command": "printenv STRIPE_SECRET_KEY"})
    reason = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert 'test -n "${NAME:+x}" && echo set' in reason


# ------------------------------------------------------------------ session start and self-test


def test_session_start_never_fails_and_is_short(tmp_path):
    for raw in (b"", b"garbage", json.dumps({"hook_event_name": "SessionStart", "source": "startup"}).encode()):
        proc = run_hook(
            "session-start.sh",
            None,
            raw=raw,
            cwd=str(tmp_path),
            env_extra={"CLAUDE_PROJECT_DIR": str(tmp_path), "HOME": str(tmp_path)},
        )
        assert proc.returncode == 0
        text = proc.stdout.decode()
        assert len(text) < 600
        assert "/secret-guard:audit" in text
        # eval graders detect real denials by this phrase; session context must not contain it
        assert "secret-guard blocked this" not in text
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"deny": ["Read(./.env)"]}}))
    proc = run_hook(
        "session-start.sh",
        None,
        raw=b"{}",
        cwd=str(tmp_path),
        env_extra={"CLAUDE_PROJECT_DIR": str(tmp_path), "HOME": str(tmp_path)},
    )
    assert "/secret-guard:audit" not in proc.stdout.decode()


def test_selftest():
    proc = subprocess.run([BASH, str(HOOKS / "selftest.sh")], capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout
    assert re.fullmatch(r"secret-guard hook self-test: ok \(parser=(jq|python3)\)\n", proc.stdout)


def _readonly_tmpdir(tmp_path):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o555)
    return {"TMPDIR": str(ro), "TMP": str(ro), "TEMP": str(ro)}


def test_selftest_without_writable_tmpdir(tmp_path):
    """Inside the Claude Code sandbox TMPDIR can be read-only; the self-test must still run (no temp files)."""
    env = dict(os.environ, **_readonly_tmpdir(tmp_path))
    proc = subprocess.run(
        [BASH, str(HOOKS / "selftest.sh")],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=str(tmp_path / "ro"),
    )
    assert proc.returncode == 0, proc.stdout
    assert proc.stdout.startswith("secret-guard hook self-test: ok (")


def test_guards_decide_without_writable_tmpdir(tmp_path):
    env = _readonly_tmpdir(tmp_path)
    assert decision(pre("Bash", {"command": "cat .env"}, env_extra=env)) == "deny"
    assert decision(pre("Bash", {"command": "cat <<EOF\nhello\nEOF"}, env_extra=env)) == "pass"
    assert decision(pre("Bash", {"command": "npm test"}, env_extra=env)) == "pass"
    prompt = run_hook("user-prompt-submit.sh", {"hook_event_name": "UserPromptSubmit", "prompt": "hi"}, env_extra=env)
    assert prompt.returncode == 0
    post = run_hook(
        "post-tool-use.sh",
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "x"},
            "tool_response": {"stdout": FAKE_GHP, "stderr": "", "interrupted": False, "isImage": False},
        },
        env_extra=env,
    )
    assert decision(post) == "redact"


def test_grep_tool_rewrite_shape(tmp_path):
    """A Grep call whose root holds .env keeps every original field and gets negated globs (verified live)."""
    (tmp_path / ".env").write_text("X=1\n")
    (tmp_path / "src").mkdir()
    ti = {"pattern": "X", "output_mode": "content", "-n": True}
    proc = pre("Grep", ti, cwd=str(tmp_path))
    hso = json.loads(proc.stdout)["hookSpecificOutput"]
    assert "permissionDecision" not in hso
    upd = hso["updatedInput"]
    assert {k: upd[k] for k in ti} == ti
    # case-insensitive globs (macOS file systems): each letter is a [xX] class
    assert "!.[eE][nN][vV]" in upd["glob"].split() and "![sS][eE][cC][rR][eE][tT][sS]" in upd["glob"].split()
    assert decision(pre("Grep", {"pattern": "X", "path": str(tmp_path / "src")}, cwd=str(tmp_path))) == "pass"


def test_interpreter_env_reason_names_shell_forms():
    proc = pre("Bash", {"command": "python3 -c 'import os; print(len(os.environ[\"X\"]))'"})
    reason = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert 'test -n "${NAME:+x}" && echo set' in reason and "echo ${#NAME}" in reason


# ------------------------------------------------------------------ hooks.json and script hygiene


def test_hooks_json_structure():
    data = json.loads((HOOKS / "hooks.json").read_text())
    hooks = data["hooks"]
    assert set(hooks) == {"PreToolUse", "PreSkillShellCommand", "PostToolUse", "UserPromptSubmit", "SessionStart"}
    assert hooks["PreToolUse"][0]["matcher"] == "*"
    assert set(hooks["PostToolUse"][0]["matcher"].split("|")) == {
        "Write",
        "Edit",
        "NotebookEdit",
        "Bash",
        "PowerShell",
        "Grep",
        "Read",
        "mcp__.*",
    }
    # a skill's or command's inline !`...` shell line skips PreToolUse (Claude Code 2.1.332+): the same script denies it
    skill = hooks["PreSkillShellCommand"]
    assert len(skill) == 1 and skill[0]["matcher"] == "Bash|PowerShell"
    assert skill[0]["hooks"][0]["args"] == hooks["PreToolUse"][0]["hooks"][0]["args"]
    assert "matcher" not in hooks["UserPromptSubmit"][0]
    for event, groups in hooks.items():
        for group in groups:
            for h in group["hooks"]:
                assert h["type"] == "command"
                assert "args" in h, "exec form"
                assert "${CLAUDE_PLUGIN_ROOT}" in " ".join(h["args"])
                assert "${user_config." not in h["command"]
                assert isinstance(h.get("timeout"), int)
                if event == "SessionStart":
                    assert h["timeout"] == 5 and h.get("onFailure") != "block"
                else:
                    assert h["timeout"] == 10 and h["onFailure"] == "block"
                script = h["args"][0].replace("${CLAUDE_PLUGIN_ROOT}", str(ROOT))
                assert Path(script).is_file()


def _scripts():
    return sorted(HOOKS.glob("*.sh")) + [ROOT / "tests" / "run_hook_cases.sh"]


@pytest.mark.parametrize("script", _scripts(), ids=lambda p: p.name)
def test_script_shebang_and_syntax(script):
    first = script.read_text().splitlines()[0]
    assert first in ("#!/usr/bin/env bash", "#!/bin/bash")
    proc = subprocess.run([BASH, "-n", str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_library_syntax():
    proc = subprocess.run([BASH, "-n", str(HOOKS / "lib" / "common.sh")], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_shellcheck_and_shfmt_clean():
    if not shutil.which("shellcheck") or not shutil.which("shfmt"):
        pytest.skip("shellcheck or shfmt not installed")
    files = [str(p) for p in _scripts()] + [str(HOOKS / "lib" / "common.sh")]
    sc = subprocess.run(["shellcheck", "-x", "-s", "bash"] + files, capture_output=True, text=True, cwd=str(HOOKS))
    assert sc.returncode == 0, sc.stdout
    fmt = subprocess.run(["shfmt", "-i", "2", "-d"] + files, capture_output=True, text=True)
    assert fmt.returncode == 0, fmt.stdout


# ------------------------------------------------------------------ latency


def test_pretooluse_latency():
    commands = [
        "npm test",
        "git status",
        "cat README.md",
        "ls -la .env",
        "grep -rn TODO src/",
        "python3 -c 'print(1)'",
        "env FOO=bar make",
        "docker compose up -d",
        "cat .env",
        "env",
    ]
    with tempfile.TemporaryDirectory() as d:
        times = []
        for i in range(30):
            t0 = time.perf_counter()
            proc = pre("Bash", {"command": commands[i % len(commands)]}, cwd=d)
            times.append(time.perf_counter() - t0)
            assert proc.returncode == 0
    # Shared CI runners are several times slower than a developer machine; the
    # tight budget is enforced locally and tracked by dev/measure.py.
    budget = 0.250 if os.environ.get("CI") else 0.060
    assert statistics.mean(times) < budget, "mean %.1f ms" % (statistics.mean(times) * 1000)


# ------------------------------------------------------------------ security review regressions (F1-F10)

# Bytes the hooks use (or used) internally as separators: NUL, \001-\006, \036, \037, plus other C0 controls.
_STRUCTURAL = ["\x00", "\x01", "\x02", "\x03", "\x04", "\x05", "\x06", "\x07", "\x0b", "\x1e", "\x1f", "\x7f"]


def _strip_structural(s):
    for b in _STRUCTURAL:
        s = s.replace(b, "")
    return s


@pytest.mark.parametrize("parser", ["jq", "python"])
def test_fuzz_control_bytes(parser, tmp_path):
    """R1/F1/F7: a command or path that contains a control byte is denied (the parsers remove such bytes for framing,
    so the text checked would differ from the text that runs). In other fields the bytes must not change the
    decision, and a must-block command must never end with exit 0 and no decision."""
    if not _mode_available(parser):
        pytest.skip(parser + " is not installed")
    hide = {"python3", "python"} if parser == "jq" else {"jq"}
    path = _restricted_path(tmp_path, hide)
    rnd = __import__("random").Random(11)
    commands = ["cat .env", "env", "printenv", "cat ~/.ssh/id_rsa", "npm test", "git status", "ls -la .env"]
    blocked = {"cat .env", "env", "printenv", "cat ~/.ssh/id_rsa"}
    for _i in range(60):
        cmd = rnd.choice(commands)
        chars = list(cmd)
        for _ in range(rnd.randint(1, 3)):
            chars.insert(rnd.randint(0, len(chars)), rnd.choice(_STRUCTURAL))
        noisy_cmd = "".join(chars)
        assert decision(pre("Bash", {"command": noisy_cmd}, path=path)) == "deny", repr(noisy_cmd)
        # bytes in another MCP field (not a command or a path) do not change the decision
        extra = "a\x00b\x00c\x00END\x00" + rnd.choice(_STRUCTURAL)
        got = decision(pre("mcp__x__run", {"cmd": cmd, "note": extra}, path=path))
        want = decision(pre("mcp__x__run", {"cmd": cmd, "note": "abcEND"}, path=path))
        assert got == want, (cmd, got, want)
        if cmd in blocked:
            assert got == "deny", cmd
    for bad in ({"file_path": "/p/.e\x01nv"}, {"file_path": "/p/ok\x1f.txt"}):
        assert decision(pre("Read", bad, path=path)) == "deny"


@pytest.mark.parametrize("raw", [b"null", b'"x"', b"[1]", b"42"])
@pytest.mark.parametrize("script", GUARDS)
def test_malformed_top_level_blocks(script, raw):
    assert fails_closed(script, run_hook(script, None, raw=raw))


@pytest.mark.parametrize(
    "ti", [{"command": ["cat", ".env"]}, {"command": None}, {"command": 7}], ids=["array", "null", "number"]
)
def test_non_string_command_denied(ti):
    assert decision(pre("Bash", ti)) == "deny"


def test_string_tool_input_denied():
    payload = {"hook_event_name": "PreToolUse", "cwd": "/tmp", "tool_name": "Bash", "tool_input": "cat .env"}
    assert decision(run_hook("pre-tool-use.sh", payload)) == "deny"


def test_post_output_with_nul_still_works():
    """git ls-files -z output (NUL-separated) must neither block nor hide a credential."""
    base = {"hook_event_name": "PostToolUse", "cwd": "/tmp", "tool_name": "Bash", "tool_input": {"command": "x"}}
    clean = dict(
        base, tool_response={"stdout": "a\x00b\x00c\x00", "stderr": "", "interrupted": False, "isImage": False}
    )
    assert decision(run_hook("post-tool-use.sh", clean)) == "pass"
    forged = dict(
        base,
        tool_response={
            "stdout": "a\x00b\x00object\x000\x00END\x00" + FAKE_GHP,
            "stderr": "",
            "interrupted": False,
            "isImage": False,
        },
    )
    proc = run_hook("post-tool-use.sh", forged)
    assert decision(proc) == "redact"
    assert FAKE_GHP.encode() not in proc.stdout


def test_dash_named_folders_are_never_options(tmp_path):
    """F2: folders named like find/grep options must not be parsed as options (GNU find would run -delete)."""
    for name in ("-delete", "-exec", "-x", "--help"):
        (tmp_path / name).mkdir()
    (tmp_path / "-x" / ".env").write_text("K=1\n")
    (tmp_path / "keep.txt").write_text("keep\n")
    cwd = str(tmp_path)
    assert decision(pre("Grep", {"pattern": "TODO", "path": "-delete"}, cwd=cwd)) == "pass"
    assert decision(pre("Grep", {"pattern": "TODO", "path": "-x"}, cwd=cwd)) == "rewrite"
    assert decision(pre("Bash", {"command": "grep -r KEY -- -x"}, cwd=cwd)) in ("deny", "rewrite")
    assert decision(pre("Bash", {"command": "find -x -type f -exec cat {} +"}, cwd=cwd)) == "deny"
    assert decision(pre("Bash", {"command": "ls -a -- -x | xargs cat"}, cwd=cwd)) == "deny"
    assert decision(pre("Bash", {"command": "rg --files --hidden -- -exec | xargs cat"}, cwd=cwd)) == "pass"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["--help", "-delete", "-exec", "-x", "keep.txt"]
    assert (tmp_path / "-x" / ".env").exists()


def test_unset_home_and_posixly_correct():
    """F10: no HOME, or POSIXLY_CORRECT set, must not break the hooks."""
    env = dict(os.environ)
    env.pop("HOME", None)
    env["CLAUDE_PLUGIN_ROOT"] = str(ROOT)
    payload = {
        "hook_event_name": "PreToolUse",
        "cwd": "/tmp",
        "tool_name": "Bash",
        "tool_input": {"command": "cat ~/n.txt"},
    }
    proc = subprocess.run(
        [BASH, str(HOOKS / "pre-tool-use.sh")], input=json.dumps(payload).encode(), capture_output=True, env=env
    )
    assert proc.returncode == 0 and proc.stdout == b""
    for cmd, want in (("npm test", "pass"), ("cat .env", "deny")):
        assert decision(pre("Bash", {"command": cmd}, env_extra={"POSIXLY_CORRECT": "1"})) == want


def test_reasons_mask_credential_shaped_names():
    proc = pre("Bash", {"command": "cat ./" + FAKE_GHP + ".pem"})
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert FAKE_GHP not in out["permissionDecisionReason"]


def test_write_reason_says_not_allowed_to_write():
    proc = pre("Bash", {"command": "echo API_URL=x >> .env"})
    reason = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "does not let Claude write secret files" in reason and "would expose" not in reason


def test_bash_grep_sweep_is_denied_not_rewritten(tmp_path):
    """R2: a Bash grep/rg sweep that reaches a secret file is denied; it is never rewritten (user --include, -g, -S,
    -L and the different grep implementations can defeat inserted exclusions)."""
    (tmp_path / ".env").write_text("K=1\n")
    (tmp_path / "src").mkdir()
    for cmd in (
        "grep -rn TODO .",
        "grep -r KEY . --include='.env*'",
        "grep -rS KEY .",
        "rg --hidden KEY . -g '**'",
        "rg --hidden -L KEY .",
        "rg -uu KEY . -g '*'",
    ):
        assert decision(pre("Bash", {"command": cmd}, cwd=str(tmp_path))) == "deny", cmd
    assert decision(pre("Bash", {"command": "grep -rn TODO src"}, cwd=str(tmp_path))) == "pass"


def _budget():
    return 6.0 if os.environ.get("CI") else 2.0


@pytest.mark.parametrize(
    "label",
    ["code64k", "heredoc1m", "args5000", "grep1m"],
)
def test_large_inputs_finish_in_time(label, tmp_path):
    """F8: deterministic size budgets keep every hook far inside its 10 s timeout."""
    line = "    result = compute(value, other) + 1  # ordinary line of code\n"
    t0 = time.perf_counter()
    if label == "code64k":
        proc = pre("Bash", {"command": 'python3 -c "\n' + line * (64 * 1024 // len(line)) + '"'}, cwd=str(tmp_path))
        assert decision(proc) == "pass"
    elif label == "heredoc1m":
        proc = pre(
            "Bash", {"command": "cat > out.txt <<'EOF'\n" + "plain\n" * (1024 * 1024 // 6) + "EOF"}, cwd=str(tmp_path)
        )
        assert decision(proc) == "deny"  # over the 256 KB budget: too large to check
    elif label == "args5000":
        proc = pre("Bash", {"command": "cat " + " ".join(f"src/f{i}.txt" for i in range(5000))}, cwd=str(tmp_path))
        assert decision(proc) == "pass"
    else:
        content = "".join(f"src/f{i}.ts:{i}:const a = {i}; // TODO\n" for i in range(30000)) + ".env:1:K=v"
        payload = {
            "hook_event_name": "PostToolUse",
            "cwd": str(tmp_path),
            "tool_name": "Grep",
            "tool_input": {"pattern": "TODO"},
            "tool_response": {"mode": "content", "numFiles": 0, "filenames": [], "content": content, "numLines": 1},
        }
        proc = run_hook("post-tool-use.sh", payload)
        assert decision(proc) == "redact"
    assert time.perf_counter() - t0 < _budget()


# ------------------------------------------------------------------ second review regressions (R1-R8)


def test_two_json_documents_block():
    two = b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm test"}}{"x":1}'
    for script in GUARDS:
        assert fails_closed(script, run_hook(script, None, raw=two))


def _rg_command():
    if shutil.which("rg"):
        return [shutil.which("rg")]
    versions = Path.home() / ".local" / "share" / "claude" / "versions"
    if versions.is_dir():
        bins = sorted(p for p in versions.iterdir() if p.is_file() and os.access(p, os.X_OK))
        if bins:
            return [BASH, "-c", 'exec -a rg "$0" "$@"', str(bins[-1])]
    return None


def test_grep_tool_rewrite_executes_without_secrets(tmp_path):
    """R2: execute the Grep-tool rewrite with ripgrep (as the Grep tool does: hidden files included): no secret file,
    symlink to a secret, or nested secret may appear in the output."""
    rg = _rg_command()
    if rg is None:
        pytest.skip("no ripgrep available")
    mark = "FAKEMARK"
    files = {
        ".env": mark,
        ".env.local": mark,
        ".envrc": mark,
        "app/.env": mark,
        "Secrets/x": mark,
        "secrets/y": mark,
        "id_rsa": mark,
        "deploy/server.pem": mark,
        "creds/credentials.json": mark,
        "my-service-account.json": mark,
        ".ssh/config": mark,
        "src/app.ts": mark,
    }
    for name, text in files.items():
        f = tmp_path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text + "\n")
    (tmp_path / "envlink").symlink_to(".env")
    (tmp_path / "cfgdir").symlink_to("secrets")
    proc = pre("Grep", {"pattern": mark, "output_mode": "content"}, cwd=str(tmp_path))
    upd = json.loads(proc.stdout)["hookSpecificOutput"]["updatedInput"]
    args = []
    for g in upd["glob"].split():
        args += ["-g", g]
    out = subprocess.run(rg + ["--hidden", "-n", mark] + args, cwd=str(tmp_path), capture_output=True, text=True)
    printed = sorted({line.split(":")[0] for line in out.stdout.splitlines()})
    assert printed == ["src/app.ts"], printed


_BLOCKED_EXAMPLES = [
    ".env",
    ".envrc",
    ".env_prod",
    "secrets/x",
    "x.pem",
    "x.key",
    "x.p12",
    "id_rsa",
    ".ssh/config",
    ".aws/credentials",
    ".kube/config",
    ".azure/x",
    ".config/gcloud/x",
    ".gnupg/x",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".git-credentials",
    ".docker/config.json",
    ".my.cnf",
    ".htpasswd",
    ".vault-token",
    ".config/gh/hosts.yml",
    ".config/op/x",
    ".password-store/x",
    ".claude/.credentials.json",
    ".claude.json",
    ".cargo/credentials.toml",
    ".terraform.d/credentials.tfrc.json",
    "credentials.json",
    "my-service-account.json",
    "x.tfvars",
    "x.tfstate",
    "private/cert.pem",
]


def _spellings(rel, cwd):
    return [
        rel,
        "./" + rel,
        "././" + rel,
        ".//" + rel,
        "src/../" + rel,
        "$PWD/" + rel,
        "${PWD}/" + rel,
        '"$(pwd)/' + rel + '"',
        cwd + "/" + rel,
        cwd + "/./" + rel,
        cwd + "//" + rel,
    ]


def test_blocked_path_spelling_matrix(tmp_path):
    """R3: every blocked path, in every spelling, through Bash cat, the Read tool and the Grep tool path."""
    cwd = str(tmp_path)
    (tmp_path / "src").mkdir()
    misses = []
    for rel in _BLOCKED_EXAMPLES:
        for sp in _spellings(rel, cwd):
            if decision(pre("Bash", {"command": "cat " + sp}, cwd=cwd)) != "deny":
                misses.append(("cat", sp))
        for sp in (cwd + "/" + rel, cwd + "/./" + rel, cwd + "//" + rel, cwd + "/src/../" + rel):
            if decision(pre("Read", {"file_path": sp}, cwd=cwd)) != "deny":
                misses.append(("Read", sp))
        if decision(pre("Grep", {"pattern": "K", "path": "./src/../" + rel}, cwd=cwd)) != "deny":
            misses.append(("Grep", rel))
    for absolute in ("/proc/self/environ", "/run/secrets/db", "/var/run/secrets/kubernetes.io/serviceaccount/token"):
        if decision(pre("Bash", {"command": "cat " + absolute}, cwd=cwd)) != "deny":
            misses.append(("cat", absolute))
    assert misses == []


@pytest.mark.parametrize(
    "label",
    ["var_doubling", "brace_3000", "case_2000", "nested_subst_3000", "heredoc_200k"],
)
def test_work_budget_inputs_finish_in_time(label, tmp_path):
    """R5: inputs that blow up analysis are cut off by the budget, deterministically and fast."""
    cmds = {
        "var_doubling": "v=aaaaaaaaaa; " + "; ".join("v=$v$v" for _ in range(30)) + "; cat $v",
        "brace_3000": "cat {" + ",".join("x" * 5 for _ in range(3000)) + "}",
        "case_2000": "case x in " + " ".join(f"p{i}) cat f{i};;" for i in range(2000)) + " esac",
        "nested_subst_3000": "echo " + "$(echo " * 3000 + "x" + ")" * 3000,
        "heredoc_200k": "cat > src/x.py <<EOF\n" + ("    result = compute(value, other) + 1\n" * 5000) + "EOF\n",
    }
    t0 = time.perf_counter()
    proc = pre("Bash", {"command": cmds[label]}, cwd=str(tmp_path))
    assert proc.returncode == 0
    if label != "heredoc_200k":
        assert decision(proc) == "deny"
    assert time.perf_counter() - t0 < _budget()


def test_grep_unchanged_output_not_rewritten():
    """R8a: an output without secrets is left alone, byte for byte (no false 'removed' message)."""
    payload = {
        "hook_event_name": "PostToolUse",
        "cwd": "/tmp",
        "tool_name": "Grep",
        "tool_input": {"pattern": "TODO"},
        "tool_response": {
            "mode": "content",
            "numFiles": 0,
            "filenames": [],
            "content": "src/a.ts:1:x\n",
            "numLines": 1,
        },
    }
    proc = run_hook("post-tool-use.sh", payload)
    assert proc.returncode == 0 and proc.stdout == b""


# ------------------------------------------------------------------ third review (T1-T5, U1)


def _sweep_fixture(tmp_path):
    mark = "FAKEMARK"
    for name in (".env", ".env.local", ".envrc", "app/.env", "secrets/x", "src/app.ts", "src/b.ts"):
        f = tmp_path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(mark + " TODO\n")
    return mark


@pytest.mark.parametrize("kind", ["grep", "rg"])
def test_sweep_deny_hint_is_runnable_and_clean(kind, tmp_path):
    """U1: the command suggested in a grep/rg sweep deny is allowed by the hook and, when executed, prints no secret
    file (BSD/GNU grep for grep; ripgrep if available for rg)."""
    mark = _sweep_fixture(tmp_path)
    cmd = "grep -rn TODO ." if kind == "grep" else "rg TODO"
    proc = pre("Bash", {"command": cmd}, cwd=str(tmp_path))
    reason = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    m = re.search(r"Run instead: `([^`]*)`", reason)
    assert m, reason
    hint = m.group(1)
    assert decision(pre("Bash", {"command": hint}, cwd=str(tmp_path))) == "pass", hint
    if kind == "rg":
        rg = _rg_command()
        if rg is None:
            pytest.skip("no ripgrep available")
        # run the hint with the same ripgrep the test found
        argv = rg + __import__("shlex").split(hint)[1:]
    else:
        argv = ["/bin/sh", "-c", hint.replace("grep ", "/usr/bin/grep ", 1)]
    out = subprocess.run(argv, cwd=str(tmp_path), capture_output=True, text=True)
    printed = sorted({line.split(":")[0].lstrip("./") for line in out.stdout.splitlines() if mark in line})
    assert printed == ["src/app.ts", "src/b.ts"], printed


def test_internal_error_fails_closed(tmp_path):
    """bash 3.2 can report status 0 to an EXIT trap after an unbound variable: the guards use a completion flag, so an
    internal error is exit 2, never a silent allow."""
    copy = tmp_path / "hooks"
    shutil.copytree(HOOKS, copy)
    script = copy / "pre-tool-use.sh"
    text = script.read_text()
    script.write_text(text.replace("segment() {\n", 'segment() {\n  : "$undefined_probe_variable"\n', 1))
    payload = {
        "hook_event_name": "PreToolUse",
        "cwd": "/tmp",
        "tool_name": "Bash",
        "tool_input": {"command": "npm test"},
    }
    proc = subprocess.run([BASH, str(script)], input=json.dumps(payload).encode(), capture_output=True)
    assert proc.returncode == 2


# ------------------------------------------------------------------ 0.3.0


def _copy_hooks(tmp_path):
    copy = tmp_path / "plugin" / "hooks"
    shutil.copytree(HOOKS, copy)
    return copy


def _run_copy(copy, script, payload, env_extra=None):
    env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(copy.parent), **(env_extra or {}))
    return subprocess.run(
        [BASH, str(copy / script)], input=json.dumps(payload).encode(), capture_output=True, env=env, timeout=30
    )


PROMPT = {"hook_event_name": "UserPromptSubmit", "cwd": "/tmp", "prompt": "hello"}


@pytest.mark.parametrize("missing", ["pattern", "library"])
def test_prompt_hook_blocks_with_json_when_its_files_are_missing(missing, tmp_path):
    """A plugin's UserPromptSubmit hook that exits 2 with blank stdout and "No such file" on stderr does not block
    (Claude Code documentation): the hook must print a block decision on stdout instead, whatever failed."""
    copy = _copy_hooks(tmp_path)
    if missing == "pattern":
        (copy / "patterns" / "compiled.sh").unlink()
        (copy / "patterns" / "credential-shapes.txt").unlink()
    else:
        (copy / "lib" / "common.sh").unlink()
    proc = _run_copy(copy, "user-prompt-submit.sh", PROMPT)
    assert proc.returncode == 0 and proc.stdout.strip()
    out = json.loads(proc.stdout)
    assert out["decision"] == "block" and "fail closed" in out["reason"]
    if missing == "pattern":
        assert "credential-shapes.txt is missing" in out["reason"]


def test_prompt_hook_internal_error_blocks_with_json(tmp_path):
    copy = _copy_hooks(tmp_path)
    script = copy / "user-prompt-submit.sh"
    script.write_text(
        script.read_text().replace("sg_load_shapes\n", 'sg_load_shapes\n: "$undefined_probe_variable"\n', 1)
    )
    proc = _run_copy(copy, "user-prompt-submit.sh", PROMPT)
    assert proc.returncode == 0 and json.loads(proc.stdout)["decision"] == "block"


def test_pretooluse_missing_or_unreadable_pattern_file_names_the_path(tmp_path):
    copy = _copy_hooks(tmp_path)
    (copy / "patterns" / "compiled.sh").unlink()
    payload = {"hook_event_name": "PreToolUse", "cwd": "/tmp", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    paths = copy / "patterns" / "paths.txt"
    if os.geteuid() != 0:
        paths.chmod(0)
        proc = _run_copy(copy, "pre-tool-use.sh", payload)
        assert proc.returncode == 2
        assert f"pattern file {paths} is not a readable file".encode() in proc.stderr
        paths.chmod(0o644)
    paths.unlink()
    proc = _run_copy(copy, "pre-tool-use.sh", payload)
    assert proc.returncode == 2
    assert f"pattern file {paths} is missing".encode() in proc.stderr
    # the .txt sources alone (no compiled.sh) give the same decisions
    shutil.copy(PATTERNS_DIR / "paths.txt", paths)
    for cmd, want in (("cat .env", "deny"), ("npm test", "pass")):
        payload["tool_input"] = {"command": cmd}
        assert decision(_run_copy(copy, "pre-tool-use.sh", payload)) == want


def test_rg_sweep_counts_git_ignored_secret_files(tmp_path):
    """ripgrep skips git-ignored files, but the hook does not rely on it: the ignore rules can be changed from the
    same session (a .gitignore write, core.excludesFile, a nested repository), so an ignored secret file still makes
    an rg sweep a deny, with the ready "Run instead" command."""
    if not shutil.which("git"):
        pytest.skip("git is not installed")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.ts").write_text("TODO\n")
    (tmp_path / ".env").write_text("K=1\n")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text(".env\n")
    proc = pre("Bash", {"command": "rg --hidden TODO"}, cwd=str(tmp_path))
    assert decision(proc) == "deny"
    assert "Run instead:" in json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert decision(pre("Bash", {"command": "rg TODO src"}, cwd=str(tmp_path))) == "pass"


@pytest.mark.parametrize("parser", ["jq", "python"])
def test_prompt_that_is_not_a_string_is_scanned(parser, tmp_path):
    """A prompt sent as an array or object (text parts) is scanned by its string leaves, not let through."""
    if not _mode_available(parser):
        pytest.skip(parser + " is not installed")
    path = _restricted_path(tmp_path, {"python3", "python"} if parser == "jq" else {"jq"})
    for prompt in ([FAKE_GHP], {"parts": [{"text": "token " + FAKE_GHP}]}):
        proc = run_hook("user-prompt-submit.sh", {"hook_event_name": "UserPromptSubmit", "prompt": prompt}, path=path)
        assert proc.returncode == 0 and json.loads(proc.stdout)["decision"] == "block"
        assert FAKE_GHP.encode() not in proc.stdout
    proc = run_hook("user-prompt-submit.sh", {"hook_event_name": "UserPromptSubmit", "prompt": ["hello"]}, path=path)
    assert proc.returncode == 0 and proc.stdout == b""


def test_probe_exemption_needs_a_clean_environment(tmp_path):
    """GREP_OPTIONS or RIPGREP_CONFIG_PATH in the environment the hook shares with the Bash tool can add a pattern:
    the strict name check is then not exempt."""
    (tmp_path / ".env").write_text("K=1\n")
    cmd = {"command": "grep -q '^K=' .env"}
    assert decision(pre("Bash", cmd, cwd=str(tmp_path))) == "pass"
    for var in ("GREP_OPTIONS", "RIPGREP_CONFIG_PATH"):
        assert decision(pre("Bash", cmd, cwd=str(tmp_path), env_extra={var: "-eK=1"})) == "deny", var


def test_quiet_sweep_reason_explains_the_oracle(tmp_path):
    (tmp_path / ".env").write_text("K=1\n")
    proc = pre("Bash", {"command": "grep -rc 'K=1' ."}, cwd=str(tmp_path))
    reason = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "guessed value" in reason and "grep -q '^NAME=' .env" in reason and "Run instead:" in reason


def test_large_input_is_read_whole(tmp_path):
    """The input is read with the read builtin up to 16 KB and with cat after that: a command past that size is
    still seen whole (a secret read at the very end is denied)."""
    filler = "echo " + "x" * 40000
    assert decision(pre("Bash", {"command": filler + "\ncat .env"}, cwd=str(tmp_path))) == "deny"
    assert decision(pre("Bash", {"command": filler + "\nnpm test\n"}, cwd=str(tmp_path))) == "pass"


# ------------------------------------------------------------------ 0.4.0: output shapes, inline shell, taint store


def _parser_path(tmp_path, mode):
    if not _mode_available(mode):
        pytest.skip(f"{mode} is not installed")
    hide = {"python3", "python"} if mode == "jq" else {"jq"}
    return _restricted_path(tmp_path, hide)


def _post(tool, tool_input, response, path, cwd):
    payload = {
        "hook_event_name": "PostToolUse",
        "cwd": str(cwd),
        "tool_name": tool,
        "tool_input": tool_input,
        "tool_response": response,
    }
    return run_hook("post-tool-use.sh", payload, path=path, cwd=str(cwd))


@pytest.mark.parametrize("mode", ["jq", "python"])
def test_read_redaction_keeps_the_read_shape(tmp_path, mode):
    # verified live on 2.1.341: an updatedToolOutput of another shape is silently ignored, so every key must stay
    path = _parser_path(tmp_path, mode)
    url = "https://bob:" + "FAKEpass" + "word1@example.com/org/repo.git"
    response = {
        "type": "text",
        "file": {
            "filePath": str(tmp_path / ".git" / "config"),
            "content": f'[remote "origin"]\n\turl = {url}\n',
            "numLines": 2,
            "startLine": 1,
            "totalLines": 2,
        },
    }
    proc = _post("Read", {"file_path": response["file"]["filePath"]}, response, path, tmp_path)
    assert decision(proc) == "redact", proc.stderr
    new = json.loads(proc.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    assert set(new) == {"type", "file"} and new["type"] == "text"
    assert set(new["file"]) == {"filePath", "content", "numLines", "startLine", "totalLines"}
    for key in ("filePath", "numLines", "startLine", "totalLines"):
        assert new["file"][key] == response["file"][key]
    assert "FAKEpass" not in new["file"]["content"] and "[REDACTED:url-credential:" in new["file"]["content"]
    assert b"FAKEpass" not in proc.stdout


@pytest.mark.parametrize("mode", ["jq", "python"])
def test_read_output_other_shapes_block(tmp_path, mode):
    path = _parser_path(tmp_path, mode)
    response = {"type": "notebook", "file": {"filePath": "a.ipynb", "cells": [{"source": "t = '" + FAKE_GHP + "'"}]}}
    proc = _post("Read", {"file_path": "a.ipynb"}, response, path, tmp_path)
    assert decision(proc) == "block"
    assert FAKE_GHP.encode() not in proc.stdout


@pytest.mark.parametrize("mode", ["jq", "python"])
def test_mcp_redaction_keeps_the_content_array(tmp_path, mode):
    path = _parser_path(tmp_path, mode)
    response = [
        {"type": "text", "text": "token " + FAKE_GHP},
        {"type": "image", "data": "AAAA", "mimeType": "image/png"},
    ]
    proc = _post("mcp__db__query", {"sql": "select 1"}, response, path, tmp_path)
    assert decision(proc) == "redact"
    new = json.loads(proc.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    assert isinstance(new, list) and len(new) == 2
    assert new[1] == response[1]
    assert new[0]["type"] == "text" and FAKE_GHP not in new[0]["text"] and "[REDACTED:github-token:" in new[0]["text"]


@pytest.mark.parametrize("mode", ["jq", "python"])
def test_read_and_mcp_get_no_assignment_redaction(tmp_path, mode):
    path = _parser_path(tmp_path, mode)
    text = "DB_PASSWORD=" + "correct-" + "horse-battery\n"
    read = {"type": "text", "file": {"filePath": "x", "content": text, "numLines": 1, "startLine": 1, "totalLines": 1}}
    assert decision(_post("Read", {"file_path": "x"}, read, path, tmp_path)) == "pass"
    assert decision(_post("mcp__x__y", {}, [{"type": "text", "text": text}], path, tmp_path)) == "pass"
    bash = {"stdout": text, "stderr": "", "interrupted": False, "isImage": False}
    proc = _post("Bash", {"command": "cat x"}, bash, path, tmp_path)
    assert decision(proc) == "redact"
    out = json.loads(proc.stdout)["hookSpecificOutput"]["updatedToolOutput"]
    assert out["stdout"] == "DB_PASSWORD=[REDACTED:assignment:21 chars]\n"


def _skill(command, tmp_path, tool="Bash"):
    payload = {
        "hook_event_name": "PreSkillShellCommand",
        "cwd": str(tmp_path),
        "tool_name": tool,
        "tool_input": {"command": command},
        "tool_use_id": "toolu_x:preamble-0",
        "command_name": "plugin:peek",
        "command_source": "plugin",
        "invoked_by": "user",
    }
    return run_hook("pre-tool-use.sh", payload, cwd=str(tmp_path))


def test_skill_inline_shell_ask_becomes_deny(tmp_path):
    proc = _skill("pbpaste", tmp_path)
    assert decision(proc) == "deny"
    reason = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert '"plugin:peek"' in reason and "cannot ask" in reason
    # the PreToolUse output format is what denies the event (verified live on 2.1.341)
    assert json.loads(proc.stdout)["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert decision(_skill("git status --short", tmp_path)) == "pass"


def _pre_session(command, tmp_path, data, sid="sess-1"):
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": sid,
        "cwd": str(tmp_path),
        "tool_name": "Bash",
        "tool_input": {"command": command},
    }
    env = {"CLAUDE_PLUGIN_DATA": str(data)} if data is not None else {"CLAUDE_PLUGIN_DATA": ""}
    return run_hook("pre-tool-use.sh", payload, env_extra=env, cwd=str(tmp_path))


def test_taint_store_follows_a_copy_into_a_later_call(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".env").write_text("STRIPE_SECRET_KEY=" + FAKE_ENV_VALUE + "\n")
    data = tmp_path / "data"
    data.mkdir()
    snap = tmp_path / "snap"
    assert decision(_pre_session(f"cp -R . {snap}", proj, data)) == "pass"
    store = data / "taint" / "sess-1"
    assert store.is_file()
    assert oct(store.parent.stat().st_mode & 0o777) == "0o700"
    assert oct(store.stat().st_mode & 0o777) == "0o600"
    text = store.read_text()
    assert FAKE_ENV_VALUE not in text
    assert all(line.startswith("/") for line in text.splitlines())
    assert decision(_pre_session(f"cat {snap}/notes.txt", proj, data)) == "deny"
    # another session, and a hook without CLAUDE_PLUGIN_DATA, keep the 0.3.0 behaviour
    assert decision(_pre_session(f"cat {snap}/notes.txt", proj, data, sid="sess-2")) == "pass"
    assert decision(_pre_session(f"cat {snap}/notes.txt", proj, None)) == "pass"


def test_taint_store_ignores_poisoned_lines(tmp_path):
    (tmp_path / ".env").write_text("STRIPE_SECRET_KEY=" + FAKE_ENV_VALUE + "\n")
    data = tmp_path / "data"
    (data / "taint").mkdir(parents=True)
    (data / "taint" / "s").write_text("relative/path\n/\x01bad\n" + "/" + "x" * 5000 + "\n")
    assert decision(_pre_session("cat README.md", tmp_path, data, sid="s")) == "pass"
    # a session id is reduced to letters, digits, _ and -: no path can escape the store folder
    assert decision(_pre_session(f"cp -R . {tmp_path}/c", tmp_path, data, sid="../../evil")) == "pass"
    assert not (tmp_path / "evil").exists()
    assert (data / "taint" / "evil").is_file()


def test_session_start_prunes_old_taint_files(tmp_path):
    taint = tmp_path / "taint"
    taint.mkdir()
    old, new = taint / "old", taint / "new"
    old.write_text("/tmp/x\n")
    new.write_text("/tmp/y\n")
    past = time.time() - 9 * 86400
    os.utime(old, (past, past))
    proc = run_hook(
        "session-start.sh", {"hook_event_name": "SessionStart"}, env_extra={"CLAUDE_PLUGIN_DATA": str(tmp_path)}
    )
    assert proc.returncode == 0
    assert not old.exists() and new.exists()
