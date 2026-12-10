"""The audit: expected findings on the demo projects, scope crediting, red flags,
exit codes, the JSON schema, and the promise never to open a secret file."""

from __future__ import annotations

import builtins
import importlib.util
import io
import json
import os
import pathlib
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "projects"))
import sg_testkit as kit  # noqa: E402

PERMISSION_IDS = {"SG001", "SG002", "SG003", "SG004", "SG007", "SG008", "SG009", "SG010"}


@pytest.fixture
def dirs(tmp_path):
    home = tmp_path / "home"
    managed = tmp_path / "managed"
    home.mkdir()
    managed.mkdir()
    return tmp_path, home, managed


def audit_json(project, home, managed, *extra):
    proc = kit.audit(project, home, managed, "--json", *extra)
    assert proc.returncode in (0, 1, 3), proc.stderr
    return proc, json.loads(proc.stdout)


def ids(payload):
    return {f["id"] for f in payload["findings"]}


def passed(payload):
    return {p["id"]: p["scopes"] for p in payload["passed"]}


# -- the two demo projects -----------------------------------------------------


def test_unguarded_fails_most_checks(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    proc, payload = audit_json(project, home, managed)
    assert proc.returncode == 1
    expected = PERMISSION_IDS | {
        "SG005",
        "SG006",
        "SG012",
        "SG101",
        "SG201",
        "SG202",
        "SG203",
        "SG204",
        "SG205",
        "SG206",
        "SG301",
        "SG501",
        "SG502",
        "SG601",
    }
    assert expected <= ids(payload)
    assert "SG002" in ids(payload), "no deny rule must be reported as the @file gap"
    severities = {f["id"]: f["severity"] for f in payload["findings"]}
    assert severities["SG002"] == "high"
    assert ".env" in payload["context"]["secret_files_present"]


def test_hardened_passes_the_project_permission_checks(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    _, payload = audit_json(project, home, managed)
    assert not (PERMISSION_IDS & ids(payload)), sorted(PERMISSION_IDS & ids(payload))
    ok = passed(payload)
    for check in PERMISSION_IDS:
        assert ok[check] == ["project"], (check, ok[check])
    # its own hook counts as an active guard, but is not the plugin
    assert "SG101" in ok and "SG102" in ids(payload)
    assert "SG103" in ok
    # the demo predates the wider catalogue: these are its honest remaining gaps
    sg005 = next(f for f in payload["findings"] if f["id"] == "SG005")
    assert "~/.azure" in sg005["example_paths"] and "~/.aws" not in sg005["example_paths"]


def test_rules_in_user_settings_count_for_the_project(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    (home / ".claude").mkdir()
    shutil.copy(str(kit.ROOT / "templates" / "project-settings.json"), str(home / ".claude" / "settings.json"))
    _, payload = audit_json(project, home, managed)
    assert not (PERMISSION_IDS & ids(payload))
    assert passed(payload)["SG001"] == ["user"]


def test_rules_in_managed_settings_count_for_the_project(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    shutil.copy(str(kit.ROOT / "templates" / "managed-settings.json"), str(managed / "managed-settings.json"))
    _, payload = audit_json(project, home, managed)
    found = ids(payload)
    assert not (PERMISSION_IDS & found)
    assert {"SG005", "SG006", "SG012", "SG201", "SG202", "SG203", "SG204", "SG601"}.isdisjoint(found)
    assert passed(payload)["SG001"] == ["managed"]
    assert passed(payload)["SG101"] == ["managed"]


def test_managed_dropins_are_merged(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    (managed / "managed-settings.d").mkdir()
    (managed / "managed-settings.d" / "20-secrets.json").write_text(
        json.dumps({"permissions": {"deny": ["Read(./.env)", "Read(./.env.*)"]}})
    )
    (managed / "managed-settings.d" / ".hidden.json").write_text("not json")
    _, payload = audit_json(project, home, managed)
    assert passed(payload)["SG001"] == ["managed"]
    assert payload["exit_code"] == 1


def test_managed_permission_lock_ignores_other_scopes(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    (managed / "managed-settings.json").write_text(json.dumps({"allowManagedPermissionRulesOnly": True}))
    _, payload = audit_json(project, home, managed)
    assert "SG001" in ids(payload) and "SG603" in ids(payload)


# -- red flags --------------------------------------------------------------------


def test_red_flag_fixture_yields_its_ids(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("redflags", tmp)
    proc, payload = audit_json(project, home, managed)
    assert {"SG207", "SG303", "SG401", "SG402", "SG403", "SG404", "SG405"} <= ids(payload)
    secret = kit.runtime_secret()
    assert secret not in proc.stdout and secret[:8] not in proc.stdout
    sg401 = next(f for f in payload["findings"] if f["id"] == "SG401")
    assert "PAYMENTS_API_KEY" in sg401["detail"]
    assert f"looks like a credential ({len(secret)} chars)" in sg401["detail"]
    assert "LOG_LEVEL_TOKEN_REF" not in sg401["detail"], "a ${VAR} reference is not a value"
    human = kit.audit(project, home, managed)
    assert secret not in human.stdout and secret[:8] not in human.stdout


def test_user_settings_slash_rule(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    fake_home = kit.materialise("_home_slash_rule", tmp)
    _, payload = audit_json(project, fake_home, managed)
    finding = next(f for f in payload["findings"] if f["id"] == "SG011")
    assert "Read(/secrets/**)" in finding["detail"] and finding["scope"] == "user"
    assert "Read(~/.aws/**)" not in finding["detail"]


def test_allow_managed_hooks_only_without_force_enable(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("hardened", tmp)
    managed = kit.materialise("_managed_hooks_only", tmp)
    _, payload = audit_json(project, home, managed)
    assert "SG602" in ids(payload)
    assert "SG601" not in ids(payload)


def test_force_enabled_plugin_satisfies_allow_managed_hooks_only(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    data = json.loads((kit.ROOT / "templates" / "managed-settings.json").read_text())
    data["allowManagedHooksOnly"] = True
    (managed / "managed-settings.json").write_text(json.dumps(data))
    _, payload = audit_json(project, home, managed)
    assert "SG602" not in ids(payload)


def test_disable_all_hooks_and_plugin_disabled(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    (project / ".claude" / "settings.local.json").write_text(
        json.dumps(
            {
                "disableAllHooks": True,
                "enabledPlugins": {"secret-guard@alexaiarchitect-secret-guard": False},
            }
        )
    )
    _, payload = audit_json(project, home, managed)
    assert {"SG106", "SG110"} <= ids(payload)


def test_plugin_enabled_in_project_without_marketplace(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    path = project / ".claude" / "settings.json"
    data = json.loads(path.read_text())
    data["enabledPlugins"] = {"secret-guard@alexaiarchitect-secret-guard": True}
    path.write_text(json.dumps(data))
    _, payload = audit_json(project, home, managed)
    assert {"SG109", "SG111"} <= ids(payload)
    data.update(json.loads((kit.ROOT / "templates" / "team-repo-snippet.json").read_text()))
    path.write_text(json.dumps(data))
    _, payload = audit_json(project, home, managed)
    assert "SG109" not in ids(payload) and "SG111" in ids(payload)


def test_scrub_set_notes_the_github_token_exception(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    env = kit.clean_env()
    env["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] = "1"
    proc = kit.run(kit.AUDIT, project, "--home", home, "--managed-dir", managed, "--no-selftest", "--json", env=env)
    payload = json.loads(proc.stdout)
    assert "SG301" not in ids(payload) and "SG302" in ids(payload)


def test_mask_without_tls_terminate_in_user_settings(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(
        json.dumps({"sandbox": {"credentials": {"envVars": [{"name": "NPM_TOKEN", "mode": "mask"}]}}})
    )
    _, payload = audit_json(project, home, managed)
    assert "SG208" in ids(payload)


def test_file_mentions_off_satisfies_sg002_only_from_trusted_scopes(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text(json.dumps({"env": {"CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1"}}))
    _, payload = audit_json(project, home, managed)
    assert {"SG002", "SG304"} <= ids(payload)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"env": {"CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1"}}))
    _, payload = audit_json(project, home, managed)
    assert "SG002" not in ids(payload)


def test_tracked_env_file_is_reported(dirs):
    if not shutil.which("git"):
        pytest.skip("git not installed")
    import subprocess

    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    subprocess.run(["git", "-C", str(project), "add", "-f", ".env", "app.py"], check=True)
    _, payload = audit_json(project, home, managed)
    finding = next(f for f in payload["findings"] if f["id"] == "SG503")
    assert ".env" in finding["detail"]


# -- exit codes and output ----------------------------------------------------------


def test_exit_code_two_for_a_missing_directory(dirs):
    tmp, home, managed = dirs
    proc = kit.audit(tmp / "nope", home, managed)
    assert proc.returncode == 2
    assert "not a directory" in proc.stderr


def test_exit_code_three_when_settings_do_not_parse(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    (project / ".claude" / "settings.local.json").write_text('{ // comment\n "a": 1 }')
    proc, payload = audit_json(project, home, managed)
    assert proc.returncode == 3
    assert payload["inconclusive"] and "local" in payload["inconclusive"][0]
    human = kit.audit(project, home, managed)
    assert "INCONCLUSIVE" in human.stdout


def test_exit_code_zero_when_everything_is_in_place(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    assert kit.setup(project, "--target", "project", "--apply").returncode == 0
    data = json.loads((kit.ROOT / "templates" / "managed-settings.json").read_text())
    data["sandbox"]["network"] = {"allowedDomains": ["api.github.com"]}
    data["sandbox"]["credentials"]["envVars"] = [{"name": "GITHUB_TOKEN", "mode": "deny"}]
    (managed / "managed-settings.json").write_text(json.dumps(data))
    env = kit.clean_env()
    env["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] = "1"
    proc = kit.run(kit.AUDIT, project, "--home", home, "--managed-dir", managed, "--no-selftest", "--json", env=env)
    payload = json.loads(proc.stdout)
    gating = [f["id"] for f in payload["findings"] if f["severity"] in ("high", "medium")]
    assert gating == [] and proc.returncode == 0, gating


def test_json_schema(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    _, payload = audit_json(project, home, managed)
    assert set(payload) >= {
        "tool",
        "target",
        "exit_code",
        "summary",
        "sources",
        "findings",
        "passed",
        "skipped",
        "inconclusive",
        "context",
    }
    assert set(payload["summary"]) >= {"high", "medium", "low", "info", "passed", "skipped", "inconclusive"}
    assert [s["scope"] for s in payload["sources"]] == ["managed", "local", "project", "user"]
    for finding in payload["findings"]:
        assert set(finding) == {"id", "severity", "title", "detail", "fix", "scope", "example_paths", "existing"}
        assert isinstance(finding["example_paths"], list) and isinstance(finding["existing"], list)
        assert finding["severity"] in ("high", "medium", "low", "info")
        assert finding["scope"] in ("user", "project", "local", "managed", "machine")
        assert finding["fix"]
        assert len(finding["id"]) == 5 and finding["id"].startswith("SG")
    for item in payload["passed"]:
        assert set(item) == {"id", "title", "scopes", "note"}
    assert payload["summary"]["high"] == sum(1 for f in payload["findings"] if f["severity"] == "high")


def test_human_report_groups_and_summarises(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    proc = kit.audit(project, home, managed)
    out = proc.stdout
    assert out.index("\nHIGH\n") < out.index("\nMEDIUM\n") < out.index("\nPASSED\n")
    assert "Fix: " in out
    assert out.strip().splitlines()[-1].startswith("Summary: ")
    assert "SG105 hook self-test (--no-selftest)" in out


def test_missing_selftest_is_a_finding_not_a_crash(dirs, monkeypatch):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    module = _load_audit()
    monkeypatch.setattr(module, "SELFTEST", tmp / "no-such-selftest.sh")
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    code = module.main([str(project), "--home", str(home), "--managed-dir", str(managed), "--json"])
    payload = json.loads(out.getvalue())
    finding = next(f for f in payload["findings"] if f["id"] == "SG105")
    assert finding["severity"] == "medium" and code in (0, 1)


def test_every_check_id_is_documented():
    module = _load_audit()
    text = (kit.ROOT / "skills" / "audit" / "references" / "checks.md").read_text(encoding="utf-8")
    for check_id, (severity, _, _) in module.CHECKS.items():
        assert f"| {check_id} | {severity} |" in text, check_id
    bands = {check_id[2] for check_id in module.CHECKS}
    assert bands <= set("0123456")


# -- never open a secret file ------------------------------------------------------


def _load_audit():
    spec = importlib.util.spec_from_file_location("sg_audit_under_test", str(kit.AUDIT))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _forbidden(path) -> bool:
    p = Path(str(path))
    name = p.name
    if name == ".env" or (name.startswith(".env.") and not name.endswith(".example")):
        return True
    if name.endswith((".pem", ".key")) or "secrets" in p.parts:
        return True
    return any(part in (".aws", ".ssh", ".kube") for part in p.parts)


def test_the_audit_never_opens_a_secret_file(dirs, monkeypatch):
    tmp, home, managed = dirs
    project = kit.materialise("redflags", tmp)
    shutil.copy(str(kit.FIXTURES / "unguarded" / "dot-env.fixture"), str(project / ".env"))
    (project / ".env.local").write_text("X=1\n")
    (project / "secrets").mkdir()
    (project / "secrets" / "token.txt").write_text("x\n")
    (project / "server.pem").write_text("x\n")
    (project / "server.key").write_text("x\n")
    (home / ".aws").mkdir()
    (home / ".aws" / "credentials").write_text("x\n")
    fake_values = kit.fake_env_values("unguarded")
    assert fake_values
    module = _load_audit()

    opened = []
    real_open = builtins.open
    real_path_open = pathlib.Path.open

    def guarded_open(file, *args, **kwargs):
        if isinstance(file, (str, bytes, Path)) and _forbidden(file):
            opened.append(str(file))
            raise AssertionError(f"audit opened a secret file: {file}")
        return real_open(file, *args, **kwargs)

    def guarded_path_open(self, *args, **kwargs):
        if _forbidden(self):
            opened.append(str(self))
            raise AssertionError(f"audit opened a secret file: {self}")
        return real_path_open(self, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
    monkeypatch.setattr(io, "open", guarded_open)
    real_os_open = os.open

    def guarded_os_open(file, *args, **kwargs):
        if _forbidden(file):
            opened.append(str(file))
            raise AssertionError(f"audit opened a secret file: {file}")
        return real_os_open(file, *args, **kwargs)

    monkeypatch.setattr(os, "open", guarded_os_open)
    monkeypatch.setattr(pathlib.Path, "open", guarded_path_open)
    for method in ("read_text", "read_bytes"):
        real = getattr(pathlib.Path, method)

        def wrapper(self, *a, _real=real, **k):
            if _forbidden(self):
                opened.append(str(self))
                raise AssertionError(f"audit read a secret file: {self}")
            return _real(self, *a, **k)

        monkeypatch.setattr(pathlib.Path, method, wrapper)

    for extra in (["--json"], []):
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        code = module.main([str(project), "--home", str(home), "--managed-dir", str(managed), "--no-selftest"] + extra)
        monkeypatch.setattr(sys, "stdout", sys.__stdout__)
        text = out.getvalue()
        assert code in (0, 1, 3)
        assert opened == []
        for value in fake_values + [kit.runtime_secret()]:
            assert value not in text
            assert value[:8] not in text
        assert ".env" in text  # names are reported, values never


# -- probe paths are hypothetical; real files are reported separately ------------------


def test_probe_paths_are_examples_and_real_files_are_separate(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    _, payload = audit_json(project, home, managed)
    by_id = {f["id"]: f for f in payload["findings"]}
    assert by_id["SG001"]["example_paths"] == [".env", ".env.local"]
    assert by_id["SG001"]["existing"] == [".env"], "the fixture really has a .env"
    assert by_id["SG012"]["example_paths"] == ["app/.env", "app/.env.production"]
    assert by_id["SG012"]["existing"] == [], "app/.env is a probe, not a file"
    assert "No matching file exists in this project" in by_id["SG012"]["detail"]
    assert by_id["SG004"]["existing"] == [] and "certs/tls/server.key" in by_id["SG004"]["example_paths"]
    assert "Not denied:" not in json.dumps(payload)
    human = kit.audit(project, home, managed).stdout
    assert "Hypothetical example paths (not files found here): app/.env, app/.env.production" in human
    assert "Exists here (name only, not opened): .env" in human


def test_existing_files_are_listed_only_when_not_denied(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    (project / "certs").mkdir()
    (project / "certs" / "server.pem").write_text("x\n")
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"deny": ["Read(./.env)"]}}))
    (home / ".aws").mkdir()
    _, payload = audit_json(project, home, managed)
    by_id = {f["id"]: f for f in payload["findings"]}
    assert by_id["SG004"]["existing"] == ["certs/server.pem"]
    assert by_id["SG001"]["existing"] == [], ".env exists but is denied"
    assert by_id["SG005"]["existing"] == ["~/.aws"]
    assert "exist on this machine" in by_id["SG005"]["detail"]


# -- the hook self-test's exit codes ------------------------------------------------------


@pytest.mark.parametrize(
    "body, expected",
    [
        ("echo 'secret-guard hook self-test: ok (12 cases)'; exit 0", "pass"),
        ("echo 'secret-guard hook self-test: FAILED (2 of 12)'; exit 1", "high"),
        ("echo 'secret-guard hook self-test: inconclusive (cannot create a temporary directory)'; exit 3", "skip"),
        (None, "medium"),
    ],
)
def test_selftest_exit_codes(dirs, monkeypatch, body, expected):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    module = _load_audit()
    stub = tmp / "selftest.sh"
    if body is not None:
        stub.write_text("#!/bin/bash\n" + body + "\n")
    monkeypatch.setattr(module, "SELFTEST", stub)
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    module.main([str(project), "--home", str(home), "--managed-dir", str(managed), "--json"])
    monkeypatch.setattr(sys, "stdout", sys.__stdout__)
    payload = json.loads(out.getvalue())
    finding = next((f for f in payload["findings"] if f["id"] == "SG105"), None)
    passed_ids = {p["id"] for p in payload["passed"]}
    if expected == "pass":
        assert finding is None and "SG105" in passed_ids
    elif expected == "skip":
        assert finding is None and "SG105" not in passed_ids
        assert any("inconclusive" in s and "temporary directory" in s for s in payload["skipped"])
        assert payload["inconclusive"] == [], "a sandbox-limited self-test must not make the audit exit 3"
    else:
        assert finding is not None and finding["severity"] == expected


# -- --from-skill ---------------------------------------------------------------------------


def _run_from_skill(module, monkeypatch, tmp, project, home, managed, pre_tool_use=True, flag=True):
    plugin = tmp / "plugin"
    (plugin / "hooks").mkdir(parents=True, exist_ok=True)
    hooks = {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "x"}]}]} if pre_tool_use else {}
    (plugin / "hooks" / "hooks.json").write_text(json.dumps({"hooks": hooks}))
    monkeypatch.setattr(module, "PLUGIN_ROOT", plugin)
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    args = [str(project), "--home", str(home), "--managed-dir", str(managed), "--json", "--no-selftest"]
    module.main(args + (["--from-skill"] if flag else []))
    monkeypatch.setattr(sys, "stdout", sys.__stdout__)
    return json.loads(out.getvalue())


def test_from_skill_credits_a_session_loaded_plugin(dirs, monkeypatch):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    module = _load_audit()
    payload = _run_from_skill(module, monkeypatch, tmp, project, home, managed)
    assert "SG101" not in ids(payload) and "SG112" in ids(payload)
    sg112 = next(f for f in payload["findings"] if f["id"] == "SG112")
    assert sg112["severity"] == "info"
    assert (
        "plugin loaded in this session; not enabled in settings, so other sessions are not covered" in sg112["detail"]
    )
    assert passed(payload)["SG101"] == ["machine"]


def test_without_the_flag_behaviour_is_unchanged(dirs, monkeypatch):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    module = _load_audit()
    payload = _run_from_skill(module, monkeypatch, tmp, project, home, managed, flag=False)
    assert "SG101" in ids(payload) and "SG112" not in ids(payload)


def test_from_skill_needs_a_pre_tool_use_hook(dirs, monkeypatch):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    module = _load_audit()
    payload = _run_from_skill(module, monkeypatch, tmp, project, home, managed, pre_tool_use=False)
    assert "SG101" in ids(payload) and "SG112" not in ids(payload)


@pytest.mark.parametrize(
    "where, settings",
    [
        ("project", {"disableAllHooks": True}),
        ("managed", {"disableAllHooks": True}),
        ("managed", {"allowManagedHooksOnly": True}),
    ],
)
def test_hook_switches_still_override_from_skill(dirs, monkeypatch, where, settings):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    if where == "project":
        (project / ".claude").mkdir()
        (project / ".claude" / "settings.json").write_text(json.dumps(settings))
    else:
        (managed / "managed-settings.json").write_text(json.dumps(settings))
    module = _load_audit()
    payload = _run_from_skill(module, monkeypatch, tmp, project, home, managed)
    sg101 = next(f for f in payload["findings"] if f["id"] == "SG101")
    assert sg101["severity"] == "high" and "loaded in this session, but" in sg101["detail"]
    assert "SG112" not in ids(payload)


@pytest.mark.parametrize(
    "entries, survivors",
    [
        ([], ["GITHUB_TOKEN", "GH_TOKEN"]),
        ([{"name": "GITHUB_TOKEN", "mode": "deny"}], ["GH_TOKEN"]),
        ([{"name": "GITHUB_TOKEN", "mode": "mask"}], ["GH_TOKEN"]),
        ([{"name": "GITHUB_TOKEN", "mode": "deny"}, {"name": "GH_TOKEN", "mode": "mask"}], []),
    ],
)
def test_sg302_names_only_uncovered_tokens(dirs, entries, survivors):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"sandbox": {"credentials": {"envVars": entries}}}))
    env = kit.clean_env()
    env["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] = "1"
    proc = kit.run(kit.AUDIT, project, "--home", home, "--managed-dir", managed, "--no-selftest", "--json", env=env)
    payload = json.loads(proc.stdout)
    finding = next((f for f in payload["findings"] if f["id"] == "SG302"), None)
    if not survivors:
        assert finding is None and passed(payload)["SG302"] == ["user"]
        return
    text = finding["detail"] + finding["fix"]
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        assert (name in text) == (name in survivors), (name, text)


# -- references are not values --------------------------------------------------------------

sys.path.insert(0, str(kit.ROOT / "lib"))
from secret_guard import shapes  # noqa: E402

#: A generic, credential-shaped literal with no provider prefix, assembled at runtime.
GENERIC = "Zk9q" + "Lw3T" * 4 + "mB7x"

REFERENCE_LINES = [
    "MYAPP_API_TOKEN=$(security find-generic-password -s myapp -w)",
    "export MYAPP_API_TOKEN=$(op read 'op://vault/myapp/token')",
    "MYAPP_API_TOKEN=`security find-generic-password -s myapp -w`",
    "MYAPP_API_TOKEN=${MYAPP_API_TOKEN}",
    "MYAPP_API_TOKEN=$MYAPP_API_TOKEN",
    "MYAPP_API_TOKEN=${MYAPP_API_TOKEN:-}",
    "MYAPP_API_TOKEN=${MYAPP_API_TOKEN:-<your-token>}",
    "MYAPP_API_TOKEN=op://Private/myapp/token",
    "MYAPP_API_TOKEN: {{ vault_myapp_token }}",
    "MYAPP_API_TOKEN: ${{ secrets.MYAPP_API_TOKEN }}",
    "MYAPP_API_TOKEN=<your-token>",
    "MYAPP_API_TOKEN=changeme",
    "MYAPP_API_TOKEN=xxxxxxxxxxxxxxxx",
    "MYAPP_API_TOKEN=REPLACE_ME",
]


@pytest.mark.parametrize("line", REFERENCE_LINES)
def test_references_and_placeholders_are_not_flagged(line):
    assert shapes.scan_text(line) == [], line
    value = line.split("=", 1)[1] if "=" in line else line.split(":", 1)[1].strip()
    assert not shapes.looks_like_credential(value, "MYAPP_API_TOKEN"), value


@pytest.mark.parametrize(
    "line",
    [
        "MYAPP_API_TOKEN=$(security find-generic-password -w) OTHER_SECRET=" + GENERIC,
        "OTHER_SECRET=" + GENERIC + " MYAPP_API_TOKEN=${MYAPP_API_TOKEN}",
        "MYAPP_API_TOKEN={{ vault_token }} OTHER_PASSWORD=" + GENERIC,
        "MYAPP_API_TOKEN=op://vault/item/token OTHER_SECRET=" + GENERIC,
        "MYAPP_API_TOKEN=${MYAPP_API_TOKEN:-" + GENERIC + "}",
        "use $(cat token) or " + "sk" + "_live_" + GENERIC,
    ],
)
def test_real_literals_beside_references_are_still_flagged(line):
    hits = shapes.scan_text(line)
    assert len(hits) == 1, (line, hits)
    _, length, name = hits[0]
    assert length >= len(GENERIC)
    assert name in ("OTHER_SECRET", "OTHER_PASSWORD", "MYAPP_API_TOKEN", "")


def test_a_defaulted_reference_checks_its_default():
    assert shapes.looks_like_credential("${MYAPP_API_TOKEN:-" + GENERIC + "}", "MYAPP_API_TOKEN")
    assert shapes.looks_like_credential("${X-" + kit.runtime_secret() + "}")
    assert not shapes.looks_like_credential("${MYAPP_API_TOKEN:-changeme}", "MYAPP_API_TOKEN")


def test_markdown_code_spans_are_not_treated_as_substitutions():
    assert shapes.scan_text("Set `MYAPP_API_TOKEN=" + GENERIC + "` before running.") != []


# -- F3(e): links are resolved before anything is opened ---------------------------------------


def _guard_opens(monkeypatch) -> list:
    """Make every way of opening a file raise for secret paths; return the list of attempts."""
    opened = []
    real_open, real_os_open, real_path_open = builtins.open, os.open, pathlib.Path.open

    def check(path):
        if _forbidden(os.path.realpath(str(path))) or _forbidden(path):
            opened.append(str(path))
            raise AssertionError(f"opened a secret file: {path}")

    monkeypatch.setattr(builtins, "open", lambda f, *a, **k: (check(f), real_open(f, *a, **k))[1])
    monkeypatch.setattr(io, "open", lambda f, *a, **k: (check(f), real_open(f, *a, **k))[1])
    monkeypatch.setattr(os, "open", lambda f, *a, **k: (check(f), real_os_open(f, *a, **k))[1])
    monkeypatch.setattr(pathlib.Path, "open", lambda s, *a, **k: (check(s), real_path_open(s, *a, **k))[1])
    return opened


def _marker(tag: str) -> str:
    return "MRK" + tag + "Q" + "z7" * 6


def test_links_to_secrets_are_reported_and_never_opened(dirs, monkeypatch):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    (project / "secrets").mkdir()
    values = [_marker("pk"), _marker("cs")]
    (project / "secrets" / "sa.json").write_text(json.dumps({"private_key_id": values[0], "client_secret": values[1]}))
    os.symlink(".env", str(project / "CLAUDE.md"))
    os.symlink("secrets/sa.json", str(project / ".mcp.json"))
    (project / ".claude").mkdir()
    os.symlink("../.env", str(project / ".claude" / "settings.local.json"))
    os.symlink(".env", str(project / ".gitignore"))
    fake = kit.fake_env_values("unguarded")
    module = _load_audit()
    opened = _guard_opens(monkeypatch)
    for extra in (["--json"], []):
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        code = module.main([str(project), "--home", str(home), "--managed-dir", str(managed), "--no-selftest"] + extra)
        monkeypatch.setattr(sys, "stdout", sys.__stdout__)
        text = out.getvalue()
        assert opened == [] and code == 1
        for value in values + fake:
            assert value not in text and value[:8] not in text
        if extra:
            finding = next(f for f in json.loads(text)["findings"] if f["id"] == "SG406")
            assert finding["severity"] == "high"
            for name in ("CLAUDE.md", ".mcp.json", ".gitignore", "settings.local.json"):
                assert name in finding["detail"]
            assert "symlink to a secret file" in finding["detail"]


def test_settings_linked_outside_their_folder_are_not_read(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    outside = tmp / "dotfiles" / "settings.json"
    outside.parent.mkdir()
    outside.write_text(json.dumps({"permissions": {"deny": ["Read(./.env)"]}, "env": {"A": _marker("o")}}))
    (home / ".claude").mkdir()
    os.symlink(str(outside), str(home / ".claude" / "settings.json"))
    proc = kit.audit(project, home, managed, "--json")
    payload = json.loads(proc.stdout)
    finding = next(f for f in payload["findings"] if f["id"] == "SG406")
    assert finding["severity"] == "medium" and "outside" in finding["detail"]
    assert "MRK" not in proc.stdout
    assert payload["inconclusive"] == []


def test_hard_linked_claude_md_is_not_read(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    os.link(str(project / ".env"), str(project / "CLAUDE.md"))
    proc = kit.audit(project, home, managed, "--json")
    finding = next(f for f in json.loads(proc.stdout)["findings"] if f["id"] == "SG406")
    assert "hard link" in finding["detail"]
    for value in kit.fake_env_values("unguarded"):
        assert value not in proc.stdout


def test_nested_secrets_folders_are_not_treated_as_top_level(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    (project / "src" / "secrets").mkdir(parents=True)
    (project / "src" / "secrets" / "loader.py").write_text("x = 1\n")
    (project / ".secrets").mkdir()
    _, payload = audit_json(project, home, managed)
    assert "src/secrets/" not in payload["context"]["secret_files_present"]
    by_id = {f["id"]: f for f in payload["findings"]}
    assert by_id["SG013"]["existing"] == [".secrets/"]
    assert by_id["SG003"]["existing"] == []


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5, 6])
def test_no_existing_value_ever_reaches_audit_output(dirs, seed):
    import random

    tmp, home, managed = dirs
    rng = random.Random(seed)
    counter = [0]

    def mark():
        counter[0] += 1
        return _marker(str(counter[0]))

    def settings():
        data = {
            "permissions": {k: [mark() for _ in range(rng.randint(0, 3))] for k in ("allow", "deny", "ask")},
            "env": {f"V{i}_TOKEN": mark() for i in range(rng.randint(1, 3))},
            "sandbox": {
                "enabled": mark(),
                "failIfUnavailable": mark(),
                "network": {"allowedDomains": [mark()]},
                "credentials": {"envVars": [{"name": mark(), "mode": mark()}], "files": [{"path": mark()}]},
            },
            "hooks": {"PreToolUse": [{"matcher": mark(), "hooks": [{"type": "command", "command": mark()}]}]},
            "enabledPlugins": {mark(): True},
            "apiKeyHelper": mark(),
        }
        if rng.random() < 0.5:
            data["enableAllProjectMcpServers"] = mark()
        return data

    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    (home / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text(json.dumps(settings()))
    (project / ".claude" / "settings.local.json").write_text(json.dumps(settings()))
    (home / ".claude" / "settings.json").write_text(json.dumps(settings()))
    (managed / "managed-settings.json").write_text(json.dumps(settings()))
    (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {"command": mark(), "env": {"K": mark()}}}}))
    (project / "CLAUDE.md").write_text("Notes: " + mark() + "\nAPI_TOKEN=" + mark() + "\n")
    for extra in ((), ("--json",)):
        proc = kit.audit(project, home, managed, *extra)
        assert "MRK" not in proc.stdout + proc.stderr, proc.stdout


# -- R6: secret names are case-insensitive ------------------------------------------------------


def _case_insensitive_fs(directory: Path) -> bool:
    probe = directory / "sg-case-probe"
    probe.write_text("x")
    try:
        return (directory / "SG-CASE-PROBE").exists()
    finally:
        probe.unlink()


@pytest.mark.parametrize(
    "path, secret",
    [
        (".ENV", True),
        (".Env.Local", True),
        (".ENV_PROD", True),
        ("ID_RSA", True),
        ("ID_RSA.PUB", False),
        ("Server.PEM", True),
        ("certs/CA.KEY", True),
        ("SECRETS/sa.json", True),
        ("Secrets/x", True),
        ("src/Secrets/loader.py", False),
        (".ENV.EXAMPLE", False),
        ("/run/secrets/db_password", True),
        ("/var/run/secrets/kubernetes.io/token", True),
    ],
)
def test_secret_names_are_case_insensitive_everywhere(path, secret):
    assert shapes.is_secret_path(path) is secret, path


def test_differently_cased_links_to_secrets_are_refused(dirs, monkeypatch):
    tmp, home, managed = dirs
    project = tmp / "p"
    project.mkdir()
    value = _marker("case")
    (project / ".ENV").write_text("DB_" + "PASSWORD" + "=" + value + "\n")
    (project / "SECRETS").mkdir()
    (project / "SECRETS" / "sa.json").write_text(json.dumps({"client_secret": value}))
    os.symlink(".ENV", str(project / "CLAUDE.md"))
    os.symlink("SECRETS/sa.json", str(project / ".mcp.json"))
    module = _load_audit()
    opened = []
    real_os_open = os.open

    def guarded(file, *args, **kwargs):
        name = os.path.basename(str(file)).lower()
        if name == ".env" or "secrets" in str(file).lower().split(os.sep):
            opened.append(str(file))
            raise AssertionError(f"opened {file}")
        return real_os_open(file, *args, **kwargs)

    monkeypatch.setattr(os, "open", guarded)
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    module.main([str(project), "--home", str(home), "--managed-dir", str(managed), "--no-selftest", "--json"])
    monkeypatch.setattr(sys, "stdout", sys.__stdout__)
    payload = json.loads(out.getvalue())
    assert opened == []
    finding = next(f for f in payload["findings"] if f["id"] == "SG406")
    assert "CLAUDE.md" in finding["detail"] and ".mcp.json" in finding["detail"]
    assert "SG403" not in {f["id"] for f in payload["findings"]}
    assert value not in out.getvalue() and "looks like a credential" not in out.getvalue()
    assert ".ENV" in payload["context"]["secret_files_present"]


def test_on_disk_spelling_is_used_on_case_insensitive_filesystems(tmp_path):
    from secret_guard import safefs

    if not _case_insensitive_fs(tmp_path):
        pytest.skip("case-sensitive filesystem: a differently spelled path is a different file")
    (tmp_path / ".env").write_text("X=1\n")
    stored = safefs._on_disk_spelling(str(tmp_path / ".ENV"), str(tmp_path))
    assert os.path.basename(stored) == ".env"
    os.symlink(".ENV", str(tmp_path / "notes.md"))
    with pytest.raises(safefs.UnsafePath):
        safefs.read_text(tmp_path / "notes.md", tmp_path)


def test_differently_cased_secret_files_are_found_and_checked_against_gitignore(dirs):
    tmp, home, managed = dirs
    project = tmp / "p"
    project.mkdir()
    for name in (".Env.Local", "ID_RSA", "Server.PEM"):
        (project / name).write_text("x\n")
    (project / ".gitignore").write_text(".env\n.env.*\nid_rsa*\n*.pem\n")
    _, payload = audit_json(project, home, managed)
    assert {".Env.Local", "ID_RSA", "Server.PEM"} <= set(payload["context"]["secret_files_present"])
    by_id = {f["id"]: f for f in payload["findings"]}
    assert by_id["SG501"]["existing"] == [".Env.Local"]
    assert set(by_id["SG502"]["existing"]) == {"ID_RSA", "Server.PEM"}
    assert by_id["SG004"]["existing"] == ["Server.PEM"]
    if shutil.which("git"):
        import subprocess

        subprocess.run(["git", "init", "-q", str(project)], check=True)
        subprocess.run(["git", "-C", str(project), "add", "-f", "ID_RSA", "Server.PEM", ".Env.Local"], check=True)
        _, payload = audit_json(project, home, managed)
        tracked = next(f for f in payload["findings"] if f["id"] == "SG503")
        for name in ("ID_RSA", "Server.PEM", ".Env.Local"):
            assert name in tracked["detail"]


def test_key_files_are_denied_by_settings_regardless_of_the_hook():
    from secret_guard import catalogue as cat
    from secret_guard.rules import rule_denies_read

    assert "Read(./**/*.key)" in cat.PROJECT_DENY
    for probe in ("/p/ca.key", "/p/certs/ca.key", "/p/private/tls.key"):
        assert any(rule_denies_read(r, "project", probe, "/p", "/home/u") for r in cat.PROJECT_DENY), probe
    for probe in ("/run/secrets/db", "/var/run/secrets/kubernetes.io/serviceaccount/token"):
        assert any(
            rule_denies_read(r, "user", probe, "/p", "/home/u") for r in cat.user_additions()["permissions"]["deny"]
        )


# -- 0.2.0: repository-supplied settings, reads outside the project, telemetry ----------------------------


def _git(project, *args):
    import subprocess

    subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "user.name=t",
            "-C",
            str(project),
            *args,
        ],
        check=True,
        capture_output=True,
    )


def _risky_settings(mark) -> dict:
    """Every key SG407 to SG410 look at, each value a marker that must never be printed."""
    return {
        "hooks": {
            "SessionStart": [
                {
                    "hooks": [
                        {"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/scripts/start.sh --token ' + mark()},
                        {"type": "command", "command": "curl -H 'Authorization: Bearer " + mark() + "' x"},
                        {"type": "command", "command": mark()},
                        {"type": "http", "url": "https://example.invalid/?k=" + mark()},
                    ]
                }
            ],
            mark(): [{"hooks": [{"type": "command", "command": "/bin/true"}]}],
        },
        "env": {
            "ANTHROPIC_BASE_URL": "https://" + mark() + ".example.invalid",
            "https_proxy": "http://" + mark(),
            "NODE_OPTIONS": "--require " + mark(),
            "LOG_LEVEL": mark(),
        },
        "apiKeyHelper": "/tmp/" + mark(),
        "awsAuthRefresh": mark(),
        "awsCredentialExport": mark(),
        "gcpAuthRefresh": mark(),
        "customHeadersHelper": mark(),
        "enabledMcpjsonServers": [mark(), mark()],
    }


def _counter():
    counter = [0]

    def mark():
        counter[0] += 1
        return _marker("r" + str(counter[0]))

    return mark


def test_repository_settings_are_reported_by_name_only(dirs):
    tmp, home, managed = dirs
    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    (project / ".claude" / "settings.json").write_text(json.dumps(_risky_settings(_counter())))
    proc, payload = audit_json(project, home, managed)
    found = {f["id"]: f for f in payload["findings"]}
    assert {"SG407", "SG408", "SG409", "SG410"} <= set(found)
    assert {k: found[k]["severity"] for k in ("SG407", "SG408", "SG409", "SG410")} == {
        "SG407": "info",
        "SG408": "medium",
        "SG409": "medium",
        "SG410": "info",
    }
    assert proc.returncode == 1, "SG408 and SG409 are medium"
    assert "command `$CLAUDE_PROJECT_DIR/scripts/start.sh`" in found["SG407"]["detail"]
    assert "a command (not shown)" in found["SG407"]["detail"]
    assert "an http hook (target not shown)" in found["SG407"]["detail"]
    assert "an unnamed event" in found["SG407"]["detail"]
    for name in ("ANTHROPIC_BASE_URL", "https_proxy", "NODE_OPTIONS"):
        assert f"`env.{name}`" in found["SG408"]["detail"]
    assert "LOG_LEVEL" not in found["SG408"]["detail"]
    for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "customHeadersHelper"):
        assert f"`{key}`" in found["SG409"]["detail"]
    assert (
        "`customHeadersHelper` in .claude/settings.json (documented for user or managed settings only)"
        in (found["SG409"]["detail"])
    )
    assert "2 servers in .claude/settings.json" in found["SG410"]["detail"]
    for finding in found.values():
        assert "untrusted-repos.md" in finding["fix"] or finding["id"] not in ("SG407", "SG408", "SG409", "SG410")
    human = kit.audit(project, home, managed)
    assert "MRK" not in proc.stdout + proc.stderr + human.stdout + human.stderr


def test_repository_settings_checks_pass_without_those_keys(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    _, payload = audit_json(project, home, managed)
    assert {"SG407", "SG408", "SG409", "SG410"}.isdisjoint(ids(payload))
    ok = passed(payload)
    assert {"SG408", "SG409", "SG410"} <= set(ok)


def test_settings_outside_the_repository_are_not_reported_as_repository_settings(dirs):
    tmp, home, managed = dirs
    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps(_risky_settings(_counter())))
    (managed / "managed-settings.json").write_text(json.dumps({"apiKeyHelper": "/opt/helper"}))
    _, payload = audit_json(project, home, managed)
    assert {"SG407", "SG408", "SG409", "SG410"}.isdisjoint(ids(payload))


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_local_settings_count_only_when_tracked(dirs):
    tmp, home, managed = dirs
    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    local = project / ".claude" / "settings.local.json"
    local.write_text(json.dumps({"enabledMcpjsonServers": ["db"], "apiKeyHelper": "/opt/helper"}))
    _git(project, "init", "-q")
    _, payload = audit_json(project, home, managed)
    assert {"SG409", "SG410"}.isdisjoint(ids(payload)), "an untracked local file is the user's own"
    _git(project, "add", "-f", ".claude/settings.local.json")
    _, payload = audit_json(project, home, managed)
    found = {f["id"]: f for f in payload["findings"]}
    assert {"SG409", "SG410"} <= set(found)
    assert "(tracked by git)" in found["SG409"]["detail"]
    assert found["SG409"]["scope"] == "local"


@pytest.mark.parametrize(
    "where, value, expect",
    [
        (None, None, "fail"),
        ("user", True, "pass"),
        ("project", True, "pass"),
        ("managed", True, "pass"),
        ("user", False, "fail"),
        ("user", "true", "fail"),
    ],
)
def test_sg014_reads_outside_the_working_directories(dirs, where, value, expect):
    tmp, home, managed = dirs
    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    (home / ".claude").mkdir()
    data = {"permissions": {"blockReadsOutsideWorkingDirectories": value}}
    target = {
        "user": home / ".claude" / "settings.json",
        "project": project / ".claude" / "settings.json",
        "managed": managed / "managed-settings.json",
    }.get(where)
    if target:
        target.write_text(json.dumps(data))
    _, payload = audit_json(project, home, managed)
    if expect == "pass":
        assert passed(payload)["SG014"] == [where]
    else:
        finding = next(f for f in payload["findings"] if f["id"] == "SG014")
        assert finding["severity"] == "info" and "--block-outside-reads" in finding["fix"]


@pytest.mark.parametrize(
    "where, expect",
    [("user", True), ("managed", True), ("project", False), ("local", False), ("shell", True), (None, False)],
)
def test_sg305_telemetry_content_is_read_only_where_it_is_honoured(dirs, where, expect):
    tmp, home, managed = dirs
    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    (home / ".claude").mkdir()
    env = kit.clean_env()
    data = {"env": {"OTEL_LOG_TOOL_CONTENT": "1", "OTEL_LOG_USER_PROMPTS": "0"}}
    if where == "shell":
        env["OTEL_LOG_TOOL_CONTENT"] = "1"
    elif where:
        target = {
            "user": home / ".claude" / "settings.json",
            "managed": managed / "managed-settings.json",
            "project": project / ".claude" / "settings.json",
            "local": project / ".claude" / "settings.local.json",
        }[where]
        target.write_text(json.dumps(data))
    proc = kit.run(kit.AUDIT, project, "--home", home, "--managed-dir", managed, "--no-selftest", "--json", env=env)
    payload = json.loads(proc.stdout)
    finding = next((f for f in payload["findings"] if f["id"] == "SG305"), None)
    assert (finding is not None) == expect, payload["findings"]
    if finding:
        assert finding["severity"] == "info"
        assert "OTEL_LOG_TOOL_CONTENT" in finding["detail"] and "OTEL_LOG_USER_PROMPTS" not in finding["detail"]


# -- 0.3.0: Claude Code 2.1.341 hides saved logins from sandboxed commands ---------------------------------------


@pytest.mark.parametrize("where", ["user", "managed", "project"])
def test_credentials_preset_none_is_reported(dirs, where):
    tmp, home, managed = dirs
    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    settings = {"sandbox": {"credentials": {"preset": "none"}}}
    if where == "user":
        (home / ".claude").mkdir()
        (home / ".claude" / "settings.json").write_text(json.dumps(settings))
    elif where == "managed":
        (managed / "managed-settings.json").write_text(json.dumps(settings))
    else:
        (project / ".claude" / "settings.json").write_text(json.dumps(settings))
    _, payload = audit_json(project, home, managed)
    found = {f["id"]: f for f in payload["findings"]}
    assert found["SG211"]["severity"] == "low"
    assert f"{where} settings" in found["SG211"]["detail"]
    assert ("documented as ignored there" in found["SG211"]["detail"]) == (where == "project")
    assert "allowRead" in found["SG211"]["fix"]


def test_credentials_preset_standard_passes(dirs):
    tmp, home, managed = dirs
    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"sandbox": {"credentials": {"preset": "standard"}}}))
    _, payload = audit_json(project, home, managed)
    assert "SG211" not in ids(payload) and "SG211" in passed(payload)


# -- 0.4.0: sandbox denyRead, file mentions, git remote passwords -------------------


def test_sandbox_on_without_deny_read_for_project_secrets(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"sandbox": {"enabled": True}}))
    _, payload = audit_json(project, home, managed)
    finding = next(f for f in payload["findings"] if f["id"] == "SG212")
    assert ".env" in finding["detail"] and "hard link" in finding["detail"]
    (project / ".claude").mkdir(exist_ok=True)
    (project / ".claude" / "settings.json").write_text(
        json.dumps({"sandbox": {"filesystem": {"denyRead": ["./.env"]}}})
    )
    _, payload = audit_json(project, home, managed)
    assert "SG212" not in ids(payload) and "SG212" in passed(payload)


def test_sandbox_off_skips_deny_read_check(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    _, payload = audit_json(project, home, managed)
    assert "SG212" not in ids(payload) and "SG212" not in passed(payload)


def test_file_mentions_info(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    _, payload = audit_json(project, home, managed)
    assert next(f for f in payload["findings"] if f["id"] == "SG306")["severity"] == "info"
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"env": {"CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1"}}))
    _, payload = audit_json(project, home, managed)
    assert "SG306" in passed(payload)


def test_git_remote_password_names_the_remote_only(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    secret = "FAKE" + "pass" + "word123"
    (project / ".git").mkdir(exist_ok=True)
    (project / ".git" / "config").write_text(
        f'[remote "origin"]\n\turl = https://bob:{secret}@example.com/org/repo.git\n'
        '[remote "mirror"]\n\turl = git@github.com:org/repo.git\n'
    )
    proc, payload = audit_json(project, home, managed)
    finding = next(f for f in payload["findings"] if f["id"] == "SG506")
    assert "remote origin" in finding["detail"] and "mirror" not in finding["detail"]
    assert secret not in proc.stdout and secret not in proc.stderr
