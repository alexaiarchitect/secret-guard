"""Setup: dry-run writes nothing, apply backs up and makes the audit pass, a second
run is a no-op, the merge is add-only for any input, scope rules hold, unusable
files are refused, and the templates match the catalogue."""

from __future__ import annotations

import copy
import json
import os
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "projects"))
import sg_testkit as kit  # noqa: E402

sys.path.insert(0, str(kit.ROOT / "lib"))
from secret_guard import catalogue as cat  # noqa: E402
from secret_guard.merge import MergeRefused, merge_gitignore, merge_settings  # noqa: E402

PROJECT_PERMISSION_IDS = {
    "SG001",
    "SG002",
    "SG003",
    "SG004",
    "SG005",
    "SG006",
    "SG007",
    "SG008",
    "SG009",
    "SG010",
    "SG012",
    "SG501",
    "SG502",
}


@pytest.fixture
def dirs(tmp_path):
    home = tmp_path / "home"
    managed = tmp_path / "managed"
    home.mkdir()
    managed.mkdir()
    return tmp_path, home, managed


def setup_json(project, *args):
    proc = kit.setup(project, *args, "--json")
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


# -- dry run, apply, idempotence -----------------------------------------------------


def test_dry_run_writes_nothing(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("hardened", tmp)
    before = kit.snapshot(tmp)
    proc = kit.setup(project, "--target", "project")
    assert proc.returncode == 0
    assert "+   Read(./**/.env)" in proc.stdout
    assert "Dry run: nothing written" in proc.stdout
    proc = kit.setup(project, "--target", "user", "--home", home, "--env-var", "DEMO_GITHUB_TOKEN:mask:api.github.com")
    assert proc.returncode == 0 and "~/.claude/settings.json (new file)" in proc.stdout
    assert kit.snapshot(tmp) == before


def test_apply_backs_up_and_the_audit_project_checks_then_pass(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    original = (project / ".claude" / "settings.json").read_bytes()
    payload = setup_json(project, "--target", "project", "--apply")
    settings = next(f for f in payload["files"] if f["path"].endswith("settings.json"))
    assert settings["changed"] and settings["backup"]
    assert Path(settings["backup"]).read_bytes() == original
    gitignore = next(f for f in payload["files"] if f["path"].endswith(".gitignore"))
    assert gitignore["changed"] and gitignore["backup"] == "" and not gitignore["exists"]
    audit = json.loads(kit.audit(project, home, managed, "--json").stdout)
    remaining = {f["id"] for f in audit["findings"]} & PROJECT_PERMISSION_IDS
    assert remaining == set()
    # every rule the demo already had is still there, in its original order
    old_rules = json.loads(original)["permissions"]["deny"]
    new_rules = json.loads((project / ".claude" / "settings.json").read_text())["permissions"]["deny"]
    assert new_rules[: len(old_rules)] == old_rules
    assert json.loads((project / ".claude" / "settings.json").read_text())["hooks"] == json.loads(original)["hooks"]


def test_second_run_is_a_no_op(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    for target_args in (
        ("--target", "project"),
        ("--target", "user", "--home", str(home), "--env-var", "NPM_TOKEN:mask:registry.npmjs.org"),
    ):
        setup_json(project, *target_args, "--apply")
        before = kit.snapshot(tmp)
        payload = setup_json(project, *target_args, "--apply")
        assert all(not f["changed"] and f["preview"] == "" and f["backup"] == "" for f in payload["files"])
        assert kit.snapshot(tmp) == before
        proc = kit.setup(project, *target_args)
        assert "Nothing to add" in proc.stdout and "---" not in proc.stdout


def test_user_target_writes_home_settings_with_mask_prerequisite(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("unguarded", tmp)
    setup_json(
        project,
        "--target",
        "user",
        "--home",
        home,
        "--env-var",
        "DEMO_GITHUB_TOKEN:mask:api.github.com",
        "--env-var",
        "DEMO_AWS_SECRET_ACCESS_KEY",
        "--allow-domain",
        "registry.npmjs.org",
        "--apply",
    )
    data = json.loads((home / ".claude" / "settings.json").read_text())
    assert data["sandbox"]["network"]["tlsTerminate"] == {}
    assert data["sandbox"]["network"]["allowedDomains"] == ["registry.npmjs.org", "api.github.com"]
    assert {"name": "DEMO_AWS_SECRET_ACCESS_KEY", "mode": "deny"} in data["sandbox"]["credentials"]["envVars"]
    audit = json.loads(kit.audit(project, home, managed, "--json").stdout)
    found = {f["id"] for f in audit["findings"]}
    assert {"SG201", "SG202", "SG203", "SG204", "SG205", "SG206", "SG208", "SG005", "SG006"}.isdisjoint(found)


def test_no_tls_terminate_without_a_mask_entry(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    setup_json(project, "--target", "user", "--home", home, "--env-var", "NPM_TOKEN", "--apply")
    data = json.loads((home / ".claude" / "settings.json").read_text())
    assert "tlsTerminate" not in json.dumps(data)


def test_symlinked_user_settings_are_refused(dirs):
    tmp, home, _ = dirs
    real = tmp / "dotfiles" / "settings.json"
    real.parent.mkdir()
    real.write_text('{"model": "opus"}\n')
    (home / ".claude").mkdir()
    os.symlink(str(real), str(home / ".claude" / "settings.json"))
    before = kit.snapshot(tmp)
    for mode in ((), ("--apply",)):
        proc = kit.setup(tmp, "--target", "user", "--home", home, *mode)
        assert proc.returncode == 2 and "symlink" in proc.stderr, proc.stderr
        assert "--follow-symlink" in proc.stderr
        assert "Traceback" not in proc.stderr
    assert kit.snapshot(tmp) == before


# -- refusals ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        '{\n  // a comment\n  "model": "opus"\n}\n',
        "{not json",
        "[1, 2]\n",
        '{"permissions": ["Read(./.env)"]}\n',
        '{"permissions": {"deny": "Read(./.env)"}}\n',
    ],
)
def test_unusable_settings_are_refused_and_untouched(dirs, content):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    (project / ".claude").mkdir()
    path = project / ".claude" / "settings.json"
    path.write_text(content)
    before = kit.snapshot(tmp)
    proc = kit.setup(project, "--target", "project", "--apply")
    assert proc.returncode == 2
    assert "Nothing was written" in proc.stderr
    assert kit.snapshot(tmp) == before


@pytest.mark.parametrize(
    "args",
    [
        ("--target", "project", "--env-var", "NPM_TOKEN"),
        ("--target", "project", "--allow-domain", "example.com"),
        ("--target", "user", "--env-var", "1BAD"),
        ("--target", "user", "--env-var", "TOKEN:hide"),
        ("--target", "user", "--env-var", "TOKEN:deny:api.github.com"),
        ("--target", "user", "--allow-domain", "not a domain"),
        ("--target", "managed", "--ref", "main"),
        ("--target", "user", "--ref", "a" * 40),
        (
            "--target",
            "elsewhere",
        ),
    ],
)
def test_usage_errors_exit_two(dirs, args):
    tmp, home, _ = dirs
    before = kit.snapshot(tmp)
    proc = kit.setup(tmp, *args, "--home", home)
    assert proc.returncode == 2
    assert kit.snapshot(tmp) == before


# -- scope rules --------------------------------------------------------------------------


def test_project_target_never_emits_trusted_scope_keys(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    payload = setup_json(project, "--target", "project", "--apply")
    text = (project / ".claude" / "settings.json").read_text()
    for key in ("mask", "tlsTerminate", "pluginConfigs", '"allow"', '"credentials"', '"enabled"'):
        assert key not in text
    # 0.4.0: the only sandbox key in project settings is filesystem.denyRead (verified live at project scope)
    sandbox = json.loads(text)["sandbox"]
    assert list(sandbox) == ["filesystem"] and list(sandbox["filesystem"]) == ["denyRead"]
    assert "./.env" in sandbox["filesystem"]["denyRead"]
    assert all(key not in json.dumps(payload["files"]) for key in ("tlsTerminate", "pluginConfigs"))


def _bare_slash(rule: str) -> bool:
    inner = rule[rule.find("(") + 1 :] if "(" in rule else ""
    return inner.startswith("/") and not inner.startswith("//")


def test_user_target_never_emits_a_bare_slash_rule(dirs):
    rng = random.Random(7)
    for _ in range(50):
        specs = [f"VAR_{i}:" + rng.choice(["deny", "mask", "mask:api.example.com"]) for i in range(rng.randint(0, 3))]
        additions = cat.user_additions([cat.parse_env_var_spec(s) for s in specs], ["example.org"])
        rules = additions["permissions"]["deny"]
        assert rules and not any(_bare_slash(r) for r in rules)
        for entry in additions["sandbox"]["credentials"]["files"]:
            assert entry["path"].startswith("~/")


def test_managed_target_prints_and_never_writes(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    before = kit.snapshot(tmp)
    proc = kit.setup(project, "--target", "managed", "--apply", "--allow-domain", "api.github.com")
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert kit.snapshot(tmp) == before
    assert data["enabledPlugins"] == {"secret-guard@alexaiarchitect-secret-guard": True}
    source = data["extraKnownMarketplaces"]["alexaiarchitect-secret-guard"]["source"]
    assert source == {"source": "github", "repo": "alexaiarchitect/secret-guard", "ref": cat.REF_PLACEHOLDER}
    assert data["pluginConfigs"]["cc-plugin-sec-default@builtin"]["options"]["allowManagedModsOnly"] is True
    assert data["sandbox"]["network"]["allowedDomains"] == ["api.github.com"]
    assert "Print-only" in proc.stderr
    sha = "0123456789abcdef0123456789abcdef01234567"
    payload = setup_json(project, "--target", "managed", "--ref", sha)
    assert payload["managed_settings"]["extraKnownMarketplaces"]["alexaiarchitect-secret-guard"]["source"]["ref"] == sha
    assert payload["files"] == []


def test_plugin_option_names_match_the_manifest():
    manifest = json.loads((kit.ROOT / ".claude-plugin" / "plugin.json").read_text())
    assert set(cat.PLUGIN_OPTIONS_EXAMPLE) <= set(manifest["userConfig"])
    for name, value in cat.PLUGIN_OPTIONS_EXAMPLE.items():
        spec = manifest["userConfig"][name]
        if "options" in spec:
            assert value in spec["options"]


def test_templates_are_in_sync_with_the_catalogue():
    for name, text in cat.render_templates().items():
        path = kit.ROOT / "templates" / name
        assert path.is_file(), name
        assert path.read_text(encoding="utf-8") == text, (
            f"{name} is stale: run python3 lib/secret_guard/catalogue.py --write-templates"
        )


def test_templates_readme_names_every_template():
    text = (kit.ROOT / "templates" / "README.md").read_text(encoding="utf-8")
    for name in cat.render_templates():
        assert name in text


# -- .gitignore ----------------------------------------------------------------------------


def test_gitignore_merge_respects_existing_coverage():
    text = "node_modules/\n.env*\n*.pem\n"
    new, added = merge_gitignore(text, cat.GITIGNORE_ENTRIES)
    assert ".env" not in added and ".env.*" not in added and "*.pem" not in added
    assert new.startswith(text) and "*.key" in added
    assert merge_gitignore(new, cat.GITIGNORE_ENTRIES) == (new, [])


# -- the add-only property -------------------------------------------------------------------

RULE_POOL = (
    cat.PROJECT_DENY
    + cat.ASK
    + [
        "Bash(rm *)",
        "Read(./notes/**)",
        "Edit(/src/**)",
        "WebFetch(domain:example.com)",
        "Bash(npm run *)",
        "Read(~/.aws/**)",
        "Bash(env *)",
        "mcp__github__*",
        "Read(//etc/**)",
        "Bash(git commit *)",
    ]
)
UNKNOWN_VALUES = [None, 0, 1.5, "x", True, False, [], {}, {"deep": {"er": [1, {"x": None}]}}, ["a", 2]]
TRI = ["absent", True, False, "yes", None, 0]


def _rand_list(rng, pool):
    return rng.sample(pool, rng.randint(0, min(len(pool), 8)))


def random_settings(rng: random.Random) -> dict:
    data = {}
    keys = ["model", "x-custom", "hooks", "permissions", "sandbox", "env", "enabledPlugins", "$schema", "zeta"]
    rng.shuffle(keys)
    for key in keys:
        if rng.random() < 0.4:
            continue
        if key == "permissions":
            perms = {}
            for kind in rng.sample(
                [
                    "allow",
                    "deny",
                    "ask",
                    "defaultMode",
                    "additionalDirectories",
                    "x-unknown",
                    cat.BLOCK_OUTSIDE_READS,
                ],
                rng.randint(0, 7),
            ):
                if kind in ("allow", "deny", "ask"):
                    perms[kind] = _rand_list(rng, RULE_POOL)
                elif kind == cat.BLOCK_OUTSIDE_READS:
                    value = rng.choice(TRI)
                    if value != "absent":
                        perms[kind] = value
                else:
                    perms[kind] = rng.choice(UNKNOWN_VALUES)
            data[key] = perms
        elif key == "sandbox":
            sandbox = {}
            for flag in ("enabled", "failIfUnavailable", "allowUnsandboxedCommands", "autoAllowBashIfSandboxed"):
                value = rng.choice(TRI)
                if value != "absent":
                    sandbox[flag] = value
            if rng.random() < 0.5:
                sandbox["network"] = {"allowedDomains": _rand_list(rng, ["github.com", "pypi.org", "example.com"])}
                if rng.random() < 0.3:
                    sandbox["network"]["x-proxy"] = {"port": 1}
            if rng.random() < 0.5:
                files = [
                    {"path": p, "mode": rng.choice(["deny", "mask"])}
                    for p in _rand_list(rng, [e["path"] for e in cat.SANDBOX_CREDENTIAL_FILES] + ["~/.pgpass"])
                ]
                env_vars = [
                    {"name": n, "mode": rng.choice(["deny", "mask"])}
                    for n in _rand_list(rng, ["GITHUB_TOKEN", "NPM_TOKEN", "API_KEY"])
                ]
                sandbox["credentials"] = {"files": files, "envVars": env_vars, "x-extra": rng.choice(UNKNOWN_VALUES)}
            data[key] = sandbox
        else:
            data[key] = copy.deepcopy(rng.choice(UNKNOWN_VALUES))
    return data


def random_env_specs(rng):
    specs = []
    for name in rng.sample(["GITHUB_TOKEN", "NPM_TOKEN", "API_KEY", "OTHER"], rng.randint(0, 3)):
        specs.append(cat.parse_env_var_spec(name + rng.choice(["", ":deny", ":mask", ":mask:api.github.com"])))
    return specs


def assert_add_only(before: dict, after: dict) -> None:
    # unknown and known keys keep their values' presence and their order
    assert list(after)[: len(before)] == list(before)
    for key, value in before.items():
        if key in ("permissions", "sandbox"):
            continue
        if isinstance(value, dict):
            assert {k: after[key][k] for k in value} == value, f"an existing {key} entry changed"
        else:
            assert after[key] == value
    bperms = before.get("permissions") or {}
    aperms = after.get("permissions") or {}
    for kind in ("deny", "ask"):
        old = bperms.get(kind) or []
        new = aperms.get(kind) or []
        assert new[: len(old)] == old, f"an existing {kind} rule moved or vanished"
    assert aperms.get("allow") == bperms.get("allow"), "allow rules must never change"
    for key, strict in cat.PERMISSION_STRICT_BOOLEANS:
        if bperms.get(key) is strict:
            assert aperms.get(key) is strict, f"permissions.{key} was weakened"
        if key in bperms and not isinstance(bperms[key], bool):
            assert aperms[key] == bperms[key], "a non-boolean value was rewritten"
    for key, value in bperms.items():
        if key not in ("deny", "ask") and key not in dict(cat.PERMISSION_STRICT_BOOLEANS):
            assert aperms[key] == value
    bsand = before.get("sandbox") or {}
    asand = after.get("sandbox") or {}
    for flag, strict in cat.SANDBOX_STRICT_BOOLEANS:
        if bsand.get(flag) is strict:
            assert asand.get(flag) is strict, f"sandbox.{flag} was weakened"
        if flag in bsand and not isinstance(bsand[flag], bool):
            assert asand[flag] == bsand[flag], "a non-boolean value was rewritten"
    for key, value in bsand.items():
        if key not in ("enabled", "failIfUnavailable", "allowUnsandboxedCommands", "network", "credentials"):
            assert asand[key] == value
    for sub in ("network", "credentials"):
        for key, value in (bsand.get(sub) or {}).items():
            if isinstance(value, list):
                assert asand[sub][key][: len(value)] == value
            else:
                assert asand[sub][key] == value


def test_add_only_property_over_random_settings():
    rng = random.Random(20261130)
    refused = 0
    for _ in range(400):
        before = random_settings(rng)
        frozen = copy.deepcopy(before)
        additions = rng.choice(
            [
                cat.project_additions(),
                cat.user_additions(
                    random_env_specs(rng),
                    _rand_list(rng, ["api.github.com", "pypi.org"]),
                    block_outside_reads=rng.random() < 0.5,
                ),
                cat.managed_settings(),
            ]
        )
        try:
            after, changes = merge_settings(before, additions)
        except MergeRefused:
            refused += 1
            continue
        assert before == frozen, "the input object was mutated"
        assert_add_only(before, after)
        again, more = merge_settings(after, additions)
        assert more == [] and again == after, "a second merge must change nothing"
    assert refused < 400


def test_add_only_property_through_the_script(dirs):
    tmp, home, _ = dirs
    rng = random.Random(99)
    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    path = project / ".claude" / "settings.json"
    for _ in range(25):
        before = random_settings(rng)
        path.write_text(json.dumps(before, indent=2))
        proc = kit.setup(project, "--target", "project", "--apply")
        if proc.returncode == 2:
            assert json.loads(path.read_text()) == before
            continue
        assert proc.returncode == 0, proc.stderr
        assert_add_only(before, json.loads(path.read_text()))


# -- write failures (e.g. inside Claude Code's sandbox) ------------------------------------

needs_permissions = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores directory permissions"
)


@needs_permissions
@pytest.mark.parametrize("existing", [True, False])
def test_read_only_directory_fails_cleanly(dirs, existing):
    tmp, home, _ = dirs
    project = kit.materialise("hardened" if existing else "unguarded", tmp)
    locked = project / ".claude" if existing else project
    before = kit.snapshot(tmp)
    os.chmod(str(locked), 0o555)
    try:
        proc = kit.setup(project, "--target", "project", "--apply")
    finally:
        os.chmod(str(locked), 0o755)
    assert proc.returncode == 2
    assert "could not be written" in proc.stderr
    assert "run the same command yourself in a terminal" in proc.stderr
    command = proc.stderr.strip().splitlines()[-1].strip()
    assert command.startswith("python3 ") and command.endswith("--target project --apply")
    assert str(project.resolve()) in command and str(kit.SETUP) in command
    assert kit.snapshot(tmp) == before, "no partial file, no backup, no new .gitignore"


@needs_permissions
def test_read_only_home_prints_the_user_command(dirs):
    tmp, home, _ = dirs
    os.chmod(str(home), 0o555)
    try:
        proc = kit.setup(
            tmp, "--target", "user", "--home", home, "--env-var", "NPM_TOKEN:mask:registry.npmjs.org", "--apply"
        )
    finally:
        os.chmod(str(home), 0o755)
    assert proc.returncode == 2
    assert "--env-var NPM_TOKEN:mask:registry.npmjs.org" in proc.stderr and "--home" in proc.stderr
    assert list(home.iterdir()) == []


def test_a_failed_replace_leaves_no_backup_or_temp_file(tmp_path, monkeypatch):
    from secret_guard import safefs

    target = tmp_path / "settings.json"
    target.write_text('{"model": "opus"}\n')

    def broken_replace(src, dst):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(safefs.os, "replace", broken_replace)
    with pytest.raises(safefs.WriteFailed):
        safefs.write_atomic(target, "{}\n", tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["settings.json"]
    assert target.read_text() == '{"model": "opus"}\n'


def test_a_failed_write_removes_directories_it_created(tmp_path, monkeypatch):
    from secret_guard import safefs

    target = tmp_path / "new" / ".claude" / "settings.json"
    monkeypatch.setattr(safefs.os, "replace", lambda s, d: (_ for _ in ()).throw(OSError(5, "I/O error")))
    with pytest.raises(safefs.WriteFailed):
        safefs.write_atomic(target, "{}\n", tmp_path)
    assert list(tmp_path.iterdir()) == []


# -- F3: setup never prints, reads through or writes through what it should not ----------------


def marker(tag: str) -> str:
    """A fake value, assembled at run time, that must never appear in any output."""
    return "MRK" + tag + "Q" + "z7" * 6


def all_output(proc) -> str:
    return proc.stdout + proc.stderr


def _modes(project, *target):
    yield kit.setup(project, *target)
    yield kit.setup(project, *target, "--json")
    yield kit.setup(project, *target, "--apply")
    yield kit.setup(project, *target, "--json")


def test_one_line_settings_value_is_never_printed(dirs):
    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    (project / ".claude").mkdir()
    secret = marker("oneline")
    path = project / ".claude" / "settings.json"
    path.write_text(json.dumps({"env": {"NPM_TOKEN": secret}, "permissions": {"allow": ["Bash(ls)"]}}))
    for proc in _modes(project, "--target", "project"):
        assert proc.returncode == 0, proc.stderr
        assert secret not in all_output(proc) and secret[:8] not in all_output(proc)
    data = json.loads(path.read_text())
    assert data["env"]["NPM_TOKEN"] == secret and data["permissions"]["allow"] == ["Bash(ls)"]


def test_values_next_to_the_insertion_point_are_never_printed(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    (project / ".claude").mkdir()
    values = [marker(str(i)) for i in range(6)]
    settings = {
        "env": {"A_TOKEN": values[0], "B_KEY": values[1]},
        "permissions": {"deny": [values[2]], "ask": [values[3]], "allow": [values[4]]},
        "apiKeyHelper": values[5],
    }
    (project / ".claude" / "settings.json").write_text(json.dumps(settings, indent=2))
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps(settings, indent=4))
    for target in (("--target", "project"), ("--target", "user", "--home", str(home))):
        for proc in _modes(project, *target):
            assert proc.returncode == 0, proc.stderr
            for value in values:
                assert value not in all_output(proc)


def test_gitignore_symlinked_to_env_is_refused(dirs):
    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    os.symlink(".env", str(project / ".gitignore"))
    fake = kit.fake_env_values("unguarded")
    before = kit.snapshot(project)
    for mode in ((), ("--json",), ("--apply",)):
        proc = kit.setup(project, "--target", "project", *mode)
        assert proc.returncode == 2, proc.stdout
        assert "symlink" in proc.stderr and "Traceback" not in proc.stderr
        for value in fake:
            assert value not in all_output(proc) and value[:8] not in all_output(proc)
    assert kit.snapshot(project) == before, "nothing written into .env, no .env.bak"
    assert not any(p.name.startswith(".env.bak") for p in project.iterdir())


def test_settings_symlinked_to_a_secret_file_is_refused(dirs):
    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    (project / "secrets").mkdir()
    values = [marker("pk"), marker("cs")]
    (project / "secrets" / "sa.json").write_text(json.dumps({"private_key_id": values[0], "client_secret": values[1]}))
    (project / ".claude").mkdir()
    os.symlink("../secrets/sa.json", str(project / ".claude" / "settings.json"))
    before = kit.snapshot(project)
    for mode in ((), ("--json",), ("--apply",)):
        proc = kit.setup(project, "--target", "project", *mode)
        assert proc.returncode == 2
        for value in values:
            assert value not in all_output(proc)
    assert kit.snapshot(project) == before


def test_a_symlinked_claude_directory_is_refused(dirs):
    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    elsewhere = tmp / "elsewhere"
    elsewhere.mkdir()
    os.symlink(str(elsewhere), str(project / ".claude"))
    proc = kit.setup(project, "--target", "project", "--apply")
    assert proc.returncode == 2 and ".claude is a symlink" in proc.stderr
    assert list(elsewhere.iterdir()) == []


def test_a_symlinked_home_claude_directory_is_refused(dirs):
    tmp, home, _ = dirs
    elsewhere = tmp / "elsewhere"
    elsewhere.mkdir()
    os.symlink(str(elsewhere), str(home / ".claude"))
    proc = kit.setup(tmp, "--target", "user", "--home", home, "--apply")
    assert proc.returncode == 2 and "symlink" in proc.stderr
    assert list(elsewhere.iterdir()) == []


def test_a_dangling_link_at_the_backup_path_is_never_written_through(tmp_path, monkeypatch):
    from secret_guard import safefs

    target = tmp_path / "settings.json"
    target.write_text('{"model": "opus"}\n')
    victim = tmp_path / "victim.txt"
    os.symlink(str(victim), str(tmp_path / "settings.json.bak-STAMP"))
    monkeypatch.setattr(safefs.time, "strftime", lambda fmt: "STAMP")
    backup = safefs.write_atomic(target, "{}\n", tmp_path)
    assert not victim.exists(), "the dangling link was followed"
    assert backup.endswith("settings.json.bak-STAMP-1")
    assert Path(backup).read_text() == '{"model": "opus"}\n'
    assert (tmp_path / "settings.json.bak-STAMP").is_symlink()


def test_exclusive_create_refuses_a_planted_link(tmp_path):
    from secret_guard import safefs

    os.symlink(str(tmp_path / "victim"), str(tmp_path / "planted"))
    with pytest.raises(OSError):
        safefs._create_exclusive(tmp_path / "planted", b"x", 0o600)
    assert not (tmp_path / "victim").exists()


def test_apply_writes_exactly_the_faithful_merge(dirs):
    from secret_guard.merge import dump_settings

    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    (project / ".claude").mkdir()
    existing = {"env": {"X_TOKEN": marker("x")}, "permissions": {"deny": ["Bash(rm *)"]}, "zeta": [1, {"a": None}]}
    text = json.dumps(existing, indent=4) + "\n"
    (project / ".claude" / "settings.json").write_text(text)
    merged, _ = merge_settings(existing, cat.project_additions())
    assert kit.setup(project, "--target", "project", "--apply").returncode == 0
    assert (project / ".claude" / "settings.json").read_text() == dump_settings(merged, text)


@pytest.mark.parametrize("target", ["project", "user"])
def test_no_existing_value_ever_reaches_setup_output(dirs, target):
    tmp, home, _ = dirs
    rng = random.Random(4242 if target == "project" else 2424)
    counter = [0]

    def mark():
        counter[0] += 1
        return marker(str(counter[0]))

    project = tmp / "p"
    (project / ".claude").mkdir(parents=True)
    (home / ".claude").mkdir()
    path = (project if target == "project" else home) / ".claude" / "settings.json"
    extra = (
        ("--home", str(home), "--env-var", "GITHUB_TOKEN", "--allow-domain", "example.org", "--block-outside-reads")
        if target == "user"
        else ()
    )
    for _ in range(12):
        data = marked_settings(rng, mark)
        path.write_text(json.dumps(data, indent=rng.choice([2, 4])))
        for mode in ((), ("--json",), ("--apply",), ("--apply", "--json")):
            proc = kit.setup(project, "--target", target, *extra, *mode)
            assert proc.returncode in (0, 2), proc.stderr
            assert "MRK" not in all_output(proc), all_output(proc)
            assert "Traceback" not in proc.stderr


def marked_settings(rng, mark) -> dict:
    """Random settings where every scalar is a marker string."""
    data = {}
    if rng.random() < 0.8:
        data["permissions"] = {k: [mark() for _ in range(rng.randint(0, 3))] for k in ("allow", "deny", "ask")}
    if rng.random() < 0.8:
        data["env"] = {f"VAR_{i}_TOKEN": mark() for i in range(rng.randint(1, 3))}
    if rng.random() < 0.7:
        data["sandbox"] = {
            "enabled": mark(),
            "network": {"allowedDomains": [mark()]},
            "credentials": {"envVars": [{"name": "GITHUB_TOKEN", "mode": mark()}], "files": [{"path": mark()}]},
        }
    if rng.random() < 0.6:
        data["mcpServers"] = {"s": {"command": mark(), "headers": {"Authorization": mark()}}}
    data["apiKeyHelper"] = mark()
    return data


# -- F10: JSON that Claude Code would reject, and verification after writing -------------------


@pytest.mark.parametrize(
    "content",
    [
        '{"cleanupPeriodDays": 1e999, "permissions": {"deny": ["Bash(rm *)"]}}\n',
        '{"cleanupPeriodDays": NaN}\n',
        '{"cleanupPeriodDays": -Infinity}\n',
        '{"env": {"X": "\\ud800"}}\n',
        '{"model": "a", "model": "b"}\n',
    ],
)
def test_unrepresentable_json_is_refused_cleanly(dirs, content):
    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text(content)
    before = kit.snapshot(tmp)
    for mode in ((), ("--apply",)):
        proc = kit.setup(project, "--target", "project", *mode)
        assert proc.returncode == 2, proc.stdout
        assert "Traceback" not in proc.stderr and "Nothing was written" in proc.stderr
    assert kit.snapshot(tmp) == before


def test_a_write_that_does_not_read_back_is_rolled_back(tmp_path):
    from secret_guard import safefs

    target = tmp_path / "settings.json"
    target.write_text('{"model": "opus"}\n')
    with pytest.raises(safefs.WriteFailed, match="original was restored"):
        safefs.write_atomic(target, "{}\n", tmp_path, verify=lambda text: False)
    assert target.read_text() == '{"model": "opus"}\n'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["settings.json"]
    new = tmp_path / "new.json"
    with pytest.raises(safefs.WriteFailed):
        safefs.write_atomic(new, "{}\n", tmp_path, verify=lambda text: False)
    assert not new.exists()


def test_conflicting_entries_are_left_alone_with_a_warning(dirs):
    tmp, home, managed = dirs
    (home / ".claude").mkdir()
    path = home / ".claude" / "settings.json"
    existing = {
        "sandbox": {
            "enabled": "yes",
            "failIfUnavailable": 1,
            "credentials": {"envVars": [{"name": "GITHUB_TOKEN", "mode": "allow"}]},
        }
    }
    path.write_text(json.dumps(existing))
    proc = kit.setup(tmp, "--target", "user", "--home", home, "--env-var", "GITHUB_TOKEN", "--apply")
    assert proc.returncode == 0, proc.stderr
    warnings = [line for line in proc.stdout.splitlines() if line.startswith("warning:")]
    assert any("sandbox.enabled" in w for w in warnings)
    assert any("sandbox.failIfUnavailable" in w for w in warnings)
    assert any("GITHUB_TOKEN" in w and "not in effect" in w for w in warnings)
    data = json.loads(path.read_text())
    assert data["sandbox"]["enabled"] == "yes" and data["sandbox"]["failIfUnavailable"] == 1
    assert data["sandbox"]["credentials"]["envVars"][0] == {"name": "GITHUB_TOKEN", "mode": "allow"}
    project = kit.materialise("hardened", tmp)
    found = {f["id"] for f in json.loads(kit.audit(project, home, managed, "--json").stdout)["findings"]}
    assert {"SG209", "SG210"} <= found


def test_backups_are_gitignored_and_announced(dirs):
    tmp, home, managed = dirs
    project = kit.materialise("hardened", tmp)
    proc = kit.setup(project, "--target", "project", "--apply")
    assert "backup:" in proc.stdout and "*.bak-*" in proc.stdout
    assert "*.bak-*" in (project / ".gitignore").read_text()
    payload = json.loads(kit.audit(project, home, managed, "--json").stdout)
    assert "SG505" in {p["id"] for p in payload["passed"]}
    (project / ".gitignore").write_text(".env\n")
    payload = json.loads(kit.audit(project, home, managed, "--json").stdout)
    finding = next(f for f in payload["findings"] if f["id"] == "SG505")
    assert finding["existing"] and finding["existing"][0].startswith(".claude/settings.json.bak-")


# -- 0.2.0: /proc deny rule and blockReadsOutsideWorkingDirectories ------------------------------------


def test_proc_environ_rule_is_in_every_target():
    rule = "Read(//proc/**/environ)"
    assert rule in cat.project_additions()["permissions"]["deny"]
    assert rule in cat.user_additions()["permissions"]["deny"]
    assert rule in cat.managed_settings()["permissions"]["deny"]
    for name in ("project-settings.json", "user-settings.json", "managed-settings.json"):
        assert rule in (kit.ROOT / "templates" / name).read_text(encoding="utf-8"), name


def test_block_outside_reads_is_opt_in_and_only_in_user_and_managed():
    key = cat.BLOCK_OUTSIDE_READS
    assert key not in cat.project_additions()["permissions"]
    assert key not in cat.user_additions()["permissions"]
    assert cat.user_additions(block_outside_reads=True)["permissions"][key] is True
    # 0.3.0: not in the managed template by default (it changes every developer's reads); opt-in there too
    assert key not in cat.managed_settings()["permissions"]
    assert cat.managed_settings(block_outside_reads=True)["permissions"][key] is True
    for name in ("user-settings.json", "managed-settings.json"):
        assert key not in json.loads((kit.ROOT / "templates" / name).read_text())["permissions"], name


def test_block_outside_reads_user_target(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    path = home / ".claude" / "settings.json"
    dry = kit.setup(project, "--target", "user", "--home", home, "--block-outside-reads")
    assert dry.returncode == 0, dry.stderr
    assert "+ permissions.blockReadsOutsideWorkingDirectories: true" in dry.stdout
    assert not path.exists()
    assert kit.setup(project, "--target", "user", "--home", home, "--block-outside-reads", "--apply").returncode == 0
    assert json.loads(path.read_text())["permissions"][cat.BLOCK_OUTSIDE_READS] is True
    again = setup_json(project, "--target", "user", "--home", home, "--block-outside-reads")
    assert again["files"][0]["changed"] is False
    _, payload = (lambda p: (p, json.loads(p.stdout)))(kit.audit(project, home, tmp / "managed", "--json"))
    assert any(p["id"] == "SG014" and p["scopes"] == ["user"] for p in payload["passed"])


def test_without_the_flag_the_user_target_only_mentions_it(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    out = setup_json(project, "--target", "user", "--home", home)
    assert all(c["path"] != "permissions." + cat.BLOCK_OUTSIDE_READS for c in out["files"][0]["changes"])
    assert any("--block-outside-reads" in n for n in out["notes"])


@pytest.mark.parametrize("existing, expected_op", [(False, "tighten"), (True, None)])
def test_block_outside_reads_tightens_false_and_keeps_true(existing, expected_op):
    before = {"permissions": {cat.BLOCK_OUTSIDE_READS: existing}}
    after, changes = merge_settings(before, cat.user_additions(block_outside_reads=True))
    assert after["permissions"][cat.BLOCK_OUTSIDE_READS] is True
    ops = [c["op"] for c in changes if c["path"] == "permissions." + cat.BLOCK_OUTSIDE_READS]
    assert ops == ([expected_op] if expected_op else [])


def test_a_non_boolean_block_outside_reads_is_left_with_a_warning(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    (home / ".claude").mkdir()
    path = home / ".claude" / "settings.json"
    mark = marker("blk")
    path.write_text(json.dumps({"permissions": {cat.BLOCK_OUTSIDE_READS: mark}}))
    proc = kit.setup(project, "--target", "user", "--home", home, "--block-outside-reads", "--apply")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(path.read_text())["permissions"][cat.BLOCK_OUTSIDE_READS] == mark
    assert "is not a boolean" in proc.stdout
    assert "MRK" not in all_output(proc)


def test_block_outside_reads_is_refused_for_the_project_target(dirs):
    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    proc = kit.setup(project, "--target", "project", "--block-outside-reads")
    assert proc.returncode == 2 and "--target user or managed only" in proc.stderr


def test_block_outside_reads_is_opt_in_for_the_managed_target(dirs):
    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    plain = kit.setup(project, "--target", "managed")
    assert plain.returncode == 0 and cat.BLOCK_OUTSIDE_READS not in plain.stdout
    assert "--block-outside-reads adds it" in plain.stderr
    added = kit.setup(project, "--target", "managed", "--block-outside-reads")
    assert added.returncode == 0, added.stderr
    assert json.loads(added.stdout)["permissions"][cat.BLOCK_OUTSIDE_READS] is True


def test_rerun_command_keeps_the_flag(dirs, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location("sg_setup", str(kit.SETUP))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    class Args:
        target = "user"
        env_var = []
        allow_domain = []
        home = None
        block_outside_reads = True

    assert "--block-outside-reads --apply" in module.rerun_command(Args, dirs[0])


# -- 0.3.0: --follow-symlink (user target only) ------------------------------------------------


def _dotfiles_link(tmp, home, text='{"model": "opus"}\n'):
    real = tmp / "dotfiles" / "claude-settings.json"
    real.parent.mkdir(exist_ok=True)
    real.parent.chmod(0o700)
    real.write_text(text)
    real.chmod(0o600)
    (home / ".claude").mkdir(exist_ok=True)
    link = home / ".claude" / "settings.json"
    os.symlink(str(real), str(link))
    return link, real


def test_follow_symlink_dry_run_names_the_link_and_writes_nothing(dirs):
    tmp, home, _ = dirs
    link, real = _dotfiles_link(tmp, home)
    before = kit.snapshot(tmp)
    proc = kit.setup(tmp, "--target", "user", "--home", home, "--follow-symlink")
    assert proc.returncode == 0, proc.stderr
    assert f"following symlink {link} -> {real.resolve()}" in proc.stdout
    assert "Dry run: nothing written" in proc.stdout
    assert kit.snapshot(tmp) == before
    assert "opus" not in proc.stdout + proc.stderr


def test_follow_symlink_apply_writes_the_target_and_keeps_the_link(dirs):
    tmp, home, _ = dirs
    link, real = _dotfiles_link(tmp, home)
    target = real.resolve()
    proc = kit.setup(tmp, "--target", "user", "--home", home, "--follow-symlink", "--apply")
    assert proc.returncode == 0, proc.stderr
    assert link.is_symlink() and os.path.realpath(str(link)) == str(target)
    data = json.loads(target.read_text())
    assert data["model"] == "opus" and set(cat.HOME_READ_DENY) <= set(data["permissions"]["deny"])
    backups = sorted(target.parent.glob("claude-settings.json.bak-*"))
    assert len(backups) == 1 and backups[0].read_text() == '{"model": "opus"}\n'
    assert not list((home / ".claude").glob("*.bak-*")), "the backup belongs next to the real file"
    assert f"through the symlink {link}" in proc.stdout
    again = setup_json(tmp, "--target", "user", "--home", home, "--follow-symlink")
    assert again["files"][0]["changed"] is False
    assert again["files"][0]["followed_symlink"] == {"link": str(link), "target": str(target)}


@pytest.mark.parametrize("target", ["project", "managed"])
def test_follow_symlink_is_refused_for_other_targets(dirs, target):
    tmp, _, _ = dirs
    project = kit.materialise("unguarded", tmp)
    proc = kit.setup(project, "--target", target, "--follow-symlink")
    assert proc.returncode == 2 and "--follow-symlink applies to --target user only" in proc.stderr


def test_follow_symlink_still_refuses_a_linked_claude_directory(dirs):
    tmp, home, _ = dirs
    elsewhere = tmp / "elsewhere"
    elsewhere.mkdir()
    os.symlink(str(elsewhere), str(home / ".claude"))
    proc = kit.setup(tmp, "--target", "user", "--home", home, "--follow-symlink", "--apply")
    assert proc.returncode == 2 and "symlink" in proc.stderr
    assert list(elsewhere.iterdir()) == []


def test_follow_symlink_refuses_a_secret_target(dirs):
    tmp, home, _ = dirs
    secret = tmp / "dotfiles" / ".env"
    secret.parent.mkdir()
    secret.parent.chmod(0o700)
    secret.write_text("X=1\n")
    secret.chmod(0o600)
    (home / ".claude").mkdir()
    os.symlink(str(secret), str(home / ".claude" / "settings.json"))
    before = kit.snapshot(tmp)
    proc = kit.setup(tmp, "--target", "user", "--home", home, "--follow-symlink", "--apply")
    assert proc.returncode == 2 and "secret file" in proc.stderr, proc.stderr
    assert kit.snapshot(tmp) == before


@pytest.mark.parametrize("what", ["file", "parent"])
def test_follow_symlink_refuses_group_or_other_writable(dirs, what):
    tmp, home, _ = dirs
    link, real = _dotfiles_link(tmp, home)
    if what == "file":
        real.chmod(0o620)
    else:
        real.parent.chmod(0o777)
    try:
        before = kit.snapshot(tmp)
        proc = kit.setup(tmp, "--target", "user", "--home", home, "--follow-symlink", "--apply")
        assert proc.returncode == 2 and "group or others" in proc.stderr, proc.stderr
        assert kit.snapshot(tmp) == before
    finally:
        real.parent.chmod(0o700)


def test_follow_symlink_refuses_a_hard_linked_target(dirs):
    tmp, home, _ = dirs
    link, real = _dotfiles_link(tmp, home)
    os.link(str(real), str(real.parent / "other-name.json"))
    before = kit.snapshot(tmp)
    proc = kit.setup(tmp, "--target", "user", "--home", home, "--follow-symlink", "--apply")
    assert proc.returncode == 2 and "more than one hard link" in proc.stderr
    assert kit.snapshot(tmp) == before


def test_follow_target_refuses_a_file_owned_by_another_user(tmp_path, monkeypatch):
    from secret_guard import safefs

    link, real = _dotfiles_link(tmp_path, tmp_path)
    real_lstat = os.lstat
    planted = str(real.resolve())

    def fake_lstat(path, *a, **kw):
        st = real_lstat(path, *a, **kw)
        if str(path) == planted:
            values = list(st)
            values[4] = st.st_uid + 4242  # st_uid: a file another account planted
            return os.stat_result(values)
        return st

    monkeypatch.setattr(safefs.os, "lstat", fake_lstat)
    with pytest.raises(safefs.UnsafePath) as err:
        safefs.check_follow_target(link)
    assert "another user owns" in err.value.reason


def test_follow_target_refuses_a_folder_owned_by_another_user(tmp_path, monkeypatch):
    from secret_guard import safefs

    link, real = _dotfiles_link(tmp_path, tmp_path)
    real_stat = os.stat
    folder = str(real.resolve().parent)

    def fake_stat(path, *a, **kw):
        st = real_stat(path, *a, **kw)
        if str(path) == folder:
            values = list(st)
            values[4] = st.st_uid + 4242  # st_uid
            return os.stat_result(values)
        return st

    monkeypatch.setattr(safefs.os, "stat", fake_stat)
    with pytest.raises(safefs.UnsafePath) as err:
        safefs.check_follow_target(link)
    assert "owned by another user" in err.value.reason


def test_follow_target_refuses_a_link_swapped_before_the_write(tmp_path):
    from secret_guard import safefs

    link, real = _dotfiles_link(tmp_path, tmp_path)
    target = safefs.check_follow_target(link)
    other = tmp_path / "dotfiles" / "other.json"
    other.write_text("{}\n")
    other.chmod(0o600)
    swaps = []

    def swap_then_recheck():
        if not swaps:
            os.unlink(str(link))
            os.symlink(str(other), str(link))
            swaps.append(1)
        target.recheck()

    with pytest.raises(safefs.UnsafePath) as err:
        safefs.write_atomic(target.real, '{"new": 1}\n', target.real.parent, before_replace=swap_then_recheck)
    assert "points somewhere else" in err.value.reason
    assert real.read_text() == '{"model": "opus"}\n' and other.read_text() == "{}\n"
    assert sorted(p.name for p in real.parent.iterdir()) == ["claude-settings.json", "other.json"]


def test_follow_target_refuses_a_target_replaced_before_the_write(tmp_path):
    from secret_guard import safefs

    link, real = _dotfiles_link(tmp_path, tmp_path)
    target = safefs.check_follow_target(link)
    replacement = real.parent / "replacement"
    replacement.write_text('{"model": "opus"}\n')
    os.replace(str(replacement), str(target.real))
    with pytest.raises(safefs.UnsafePath) as err:
        target.recheck()
    assert "was replaced" in err.value.reason


# -- 0.4.0: denyRead, preset, file mentions --------------------------------------------


def test_project_deny_read_lists_found_secret_files(dirs):
    tmp, home, _ = dirs
    project = kit.materialise("unguarded", tmp)
    (project / "app").mkdir()
    (project / "app" / ".env").write_text("X=1\n")
    setup_json(project, "--target", "project", "--apply")
    deny_read = json.loads((project / ".claude" / "settings.json").read_text())["sandbox"]["filesystem"]["denyRead"]
    assert deny_read[: len(cat.PROJECT_SANDBOX_DENY_READ)] == cat.PROJECT_SANDBOX_DENY_READ
    assert "./app/.env" in deny_read and deny_read.count("./.env") == 1
    # add-only: a second run adds nothing
    again = setup_json(project, "--target", "project", "--apply")
    assert not any(f["changed"] for f in again["files"])


def test_user_target_sets_preset_and_optional_mentions_off(dirs):
    tmp, home, _ = dirs
    setup_json(tmp, "--target", "user", "--home", str(home), "--apply")
    data = json.loads((home / ".claude" / "settings.json").read_text())
    assert data["sandbox"]["credentials"]["preset"] == "standard"
    assert "env" not in data
    setup_json(tmp, "--target", "user", "--home", str(home), "--disable-file-mentions", "--apply")
    data = json.loads((home / ".claude" / "settings.json").read_text())
    assert data["env"] == {"CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1"}


def test_existing_preset_none_is_left_with_a_warning(dirs):
    tmp, home, _ = dirs
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"sandbox": {"credentials": {"preset": "none"}}}))
    payload = setup_json(tmp, "--target", "user", "--home", str(home), "--apply")
    assert json.loads((home / ".claude" / "settings.json").read_text())["sandbox"]["credentials"]["preset"] == "none"
    assert any("preset" in w for f in payload["files"] for w in f["warnings"])


def test_disable_file_mentions_is_user_only(dirs):
    tmp, home, _ = dirs
    proc = kit.setup(tmp, "--target", "project", "--disable-file-mentions")
    assert proc.returncode == 2 and "user only" in proc.stderr
