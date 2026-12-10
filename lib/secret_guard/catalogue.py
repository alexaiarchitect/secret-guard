"""The single source of truth for the rules and settings secret-guard recommends.

Every rule below was checked against the Claude Code documentation snapshot of
2026-11-30 (Claude Code 2.1.332); the 0.2.0 additions (`PROC_READ_DENY`,
`BLOCK_OUTSIDE_READS`) against the pages downloaded on 2026-12-05 (2.1.337).
The audit checks for these rules, setup writes them, and `templates/*.json` are
generated from them (a test keeps the two in
sync). Regenerate the templates with:

    python3 lib/secret_guard/catalogue.py --write-templates

Path prefixes (https://code.claude.com/docs/en/permissions, "How path patterns
match"): `//path` is absolute, `~/path` is from the home directory, `/path` is
relative to the *settings source*, and `path` or `./path` is relative to the
current directory. "A deny rule such as `Read(/secrets/**)` in user settings
blocks `~/.claude/secrets/**`, not a `secrets` directory in your project", so
nothing here destined for user settings uses a single leading `/`: user-scope
rules use `~/` (or `//`).

Bash rules (same page, "Wildcard patterns" and "Wrappers"): "A `*` at the end,
with a space before it, also matches the bare command", and "A deny or ask rule
matches past any leading assignment". So `Bash(env *)` would also deny the
launcher form `env FOO=bar npm test`. The catalogue therefore denies `env` only
as exact dump forms (`Bash(env)`, `Bash(env -0)`, `Bash(env --null)`), which
still apply inside pipelines and command substitutions because "Deny and ask
rules apply when any subcommand matches them, including a command nested inside
a subshell, a command substitution". `printenv` has no launcher form, so
`Bash(printenv *)` covers it with and without arguments. Other dump spellings
(`env -u X`, `/usr/bin/env`, `sh -c env`) are left to the PreToolUse hook and the
sandbox: "a deny or ask rule covers the invocation Claude usually produces and
isn't a security boundary around the program".
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

try:  # imported as part of the package
    from . import GITHUB_REPO, MARKETPLACE_NAME, PLUGIN_ID
except ImportError:  # run as a script to regenerate the templates
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from secret_guard import GITHUB_REPO, MARKETPLACE_NAME, PLUGIN_ID  # noqa: E402

SCHEMA_URL = "https://json.schemastore.org/claude-code-settings.json"

#: Placeholder for the commit SHA an organisation pins the marketplace to.
#: https://code.claude.com/docs/en/plugins/marketplace-reference: "`ref` ...
#: Branch, tag, or the full lowercase SHA of a commit ... A SHA requires Claude
#: Code v2.1.324 or later".
REF_PLACEHOLDER = "REPLACE_WITH_40_CHAR_LOWERCASE_COMMIT_SHA"

# -- permission rules ------------------------------------------------------------

#: Secret files inside the project. `./x` is anchored at the current directory;
#: `./**/x` reaches nested copies ("`**` matches across directories").
PROJECT_READ_DENY = [
    "Read(./.env)",
    "Read(./.env.*)",
    "Read(./**/.env)",
    "Read(./**/.env.*)",
    "Read(./**/.env_*)",
    "Read(./**/.env-*)",
    "Read(./secrets/**)",
    "Read(./.secrets/**)",
    "Read(./**/*.pem)",
    "Read(./**/*.key)",
    "Read(./**/.htpasswd)",
]

#: Credential stores in the home directory. `~/` forms mean the same thing in
#: every settings scope, so these are safe in user settings.
HOME_STORES = [
    ("~/.aws", True),
    ("~/.ssh", True),
    ("~/.kube", True),
    ("~/.azure", True),
    ("~/.config/gcloud", True),
    ("~/.netrc", False),
    ("~/.npmrc", False),
    ("~/.git-credentials", False),
    ("~/.docker/config.json", False),
    ("~/.config/gh/hosts.yml", False),
    ("~/.cargo/credentials.toml", False),
    ("~/.terraform.d/credentials.tfrc.json", False),
    ("~/.vault-token", False),
    ("~/.pgpass", False),
    ("~/.my.cnf", False),
    ("~/.config/op", True),
    ("~/.gnupg", True),
    ("~/.password-store", True),
]
#: Deliberately not listed: `~/.claude.json` and `~/.claude/.credentials.json`.
#: They hold Claude Code's own account state and login; the docs protect them
#: from sandboxed writes (sandboxing, "Protected paths") but say nothing about
#: whether a Read deny rule or a sandbox read block on them would disturb Claude
#: Code itself, so the hooks guard them and the rules leave them alone.
#: The five stores the brief names as core; the rest are reported at medium.
CORE_HOME_STORES = ["~/.aws", "~/.ssh", "~/.kube", "~/.azure", "~/.config/gcloud"]


def _home_rule(path: str, is_dir: bool) -> str:
    return f"Read({path}/**)" if is_dir else f"Read({path})"


HOME_READ_DENY = [_home_rule(path, is_dir) for path, is_dir in HOME_STORES]

#: Environment dumps (exact forms, see the module docstring) and the network
#: tools an injected instruction would use to send a secret out.
BASH_DENY = [
    "Bash(env)",
    "Bash(env -0)",
    "Bash(env --null)",
    "Bash(printenv *)",
    "Bash(export -p)",
    "Bash(declare -x)",
    "Bash(declare -p)",
    "Bash(set)",
    "Bash(curl *)",
    "Bash(wget *)",
]

#: Prompt before these. A bare `WebFetch` rule "Doesn't change which hosts
#: sandboxed commands can reach" (permissions, "Allow or deny every fetch"), so
#: it does not interfere with the sandbox allowlist.
ASK = [
    "Bash(git push *)",
    "WebFetch",
]

#: Where container runtimes mount secrets (Docker `/run/secrets`, Kubernetes
#: `/var/run/secrets`). `//` is the absolute form in every settings scope.
RUNTIME_READ_DENY = ["Read(//run/secrets/**)", "Read(//var/run/secrets/**)"]

#: A process's environment on Linux. Microsoft's report on the Claude Code
#: GitHub Action (2026-06-05) showed an injected prompt reading
#: `/proc/self/environ` with the Read tool; Claude Code refuses it itself since
#: 2.1.128, and the hook blocks it, but neither holds where hooks do not load
#: (`--bare`). `//` is the absolute form in every scope (permissions, "`//path`
#: | Absolute path from filesystem root"); `**` reaches `/proc/<pid>/task/<tid>/`.
PROC_READ_DENY = ["Read(//proc/**/environ)"]

PROJECT_DENY = PROJECT_READ_DENY + HOME_READ_DENY + RUNTIME_READ_DENY + PROC_READ_DENY + BASH_DENY

#: Opt-in: the file tools refuse reads outside the working directories in every
#: permission mode (settings-reference, `permissions.blockReadsOutsideWorkingDirectories`,
#: v2.1.257+, scope "Any file": "A `true` in any file applies"). Not added to
#: project settings; user and managed settings only with `--block-outside-reads`
#: (0.3.0 took it out of the managed template: it changes what every developer's
#: file tools may read, so templates/README.md lists it with the optional locks).
BLOCK_OUTSIDE_READS = "blockReadsOutsideWorkingDirectories"
PERMISSION_STRICT_BOOLEANS = [(BLOCK_OUTSIDE_READS, True)]

# -- sandbox -------------------------------------------------------------------

#: `sandbox.credentials.files` deny entries for the home stores. Sandbox paths use
#: standard conventions (`~/` is home); settings-reference "Sandbox path prefixes".
SANDBOX_CREDENTIAL_FILES = [{"path": path, "mode": "deny"} for path, _ in HOME_STORES]

#: Strict sandbox: on, refuse to start without it, no unsandboxed retry.
#: https://code.claude.com/docs/en/sandboxing "Enforce sandboxing with managed settings".
SANDBOX_STRICT_BOOLEANS = [
    ("enabled", True),
    ("failIfUnavailable", True),
    ("allowUnsandboxedCommands", False),
]

#: Keys honoured only from user settings, managed settings and `--settings`.
#: https://code.claude.com/docs/en/sandboxing "Mask credentials": "Claude Code
#: honors `mask` entries, `network.tlsTerminate`, ... only from user settings,
#: managed settings, and the `--settings` flag."
TRUSTED_SCOPE_ONLY = ("mask", "tlsTerminate", "pluginConfigs")

#: `sandbox.filesystem.denyRead` for project settings (setup --target project): secret files at the top of the project,
#: in the `./` form, which a project-scope entry resolves against the project folder. Verified live on Claude Code
#: 2.1.341 (docs/verified.md): a project-scope `denyRead` entry stops `cat` and a Python script inside the sandbox
#: from reading the file (EPERM); a hard link to the file is NOT stopped. Setup adds the secret files it finds deeper
#: in the project too. The entries apply only while the sandbox is on (user settings: setup --target user).
PROJECT_SANDBOX_DENY_READ = [
    "./.env",
    "./.env.local",
    "./.env.development",
    "./.env.development.local",
    "./.env.production",
    "./.env.production.local",
    "./.env.test",
    "./.env.test.local",
    "./.envrc",
    "./secrets",
    "./.secrets",
]

#: The sandbox's built-in credential list ("hides saved SSH and cloud logins", Claude Code 2.1.341), set explicitly
#: in user settings so that a later default change, or a `"none"` elsewhere, shows up in a diff.
CREDENTIALS_PRESET = "standard"

#: Opt-in (setup --target user --disable-file-mentions): `@file` mentions are attached without a tool call, so only
#: a Read deny rule, the UserPromptSubmit hook, or turning mentions off stops one. Honoured from the shell, user and
#: managed settings only (env-vars reference).
DISABLE_FILE_MENTIONS = "CLAUDE_CODE_DISABLE_FILE_MENTIONS"

# -- .gitignore ----------------------------------------------------------------

GITIGNORE_ENTRIES = [
    ".env",
    ".env.*",
    ".env_*",
    ".env-*",
    "*.pem",
    "*.key",
    "id_rsa*",
    "id_ed25519*",
    "/secrets/",
    "/.secrets/",
    ".htpasswd",
    ".claude/settings.local.json",
    "*.bak-*",
]
#: A file name each entry must ignore; the audit and the add-only gitignore merge
#: test coverage with these rather than by string match.
GITIGNORE_PROBES = {
    ".env": ".env",
    ".env.*": ".env.local",
    ".env_*": ".env_local",
    ".env-*": ".env-local",
    "*.pem": "server.pem",
    "*.key": "server.key",
    "id_rsa*": "id_rsa",
    "id_ed25519*": "id_ed25519",
    "/secrets/": "secrets/x",
    "/.secrets/": ".secrets/x",
    ".claude/settings.local.json": ".claude/settings.local.json",
    "*.bak-*": ".claude/settings.json.bak-20260101-000000",
}
# Probed one directory down, since `.htpasswd` matches at any depth. Built in code: written as a literal
# pair, secret scanners read it as a password assignment.
GITIGNORE_PROBES.update({name: "site/" + name for name in (".htpasswd",)})
GITIGNORE_HEADER = "# Added by secret-guard setup: never commit these"

# -- plugin options ------------------------------------------------------------

#: Example managed `pluginConfigs` values; the keys match `userConfig` in
#: `.claude-plugin/plugin.json` (a test checks this).
PLUGIN_OPTIONS_EXAMPLE = {
    "prompt_check": "block",
    "extra_blocked_paths": [],
    "allowed_paths": [],
}

#: The built-in guard's option that refuses users' own mods.
#: https://code.claude.com/docs/en/plugins/mods/admin "Stop user-installed mods from loading".
BUILTIN_GUARD_ID = "cc-plugin-sec-default@builtin"

INSTALL_COMMAND = f"claude plugin install {PLUGIN_ID} --scope project"
SCRUB_PROFILE_LINE = "export CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1"


# -- env var specs -------------------------------------------------------------


class SpecError(ValueError):
    """A `--env-var` or `--allow-domain` value that cannot be used."""


def parse_env_var_spec(spec: str) -> dict:
    """`NAME[:deny|mask[:host,host]]` -> a `sandbox.credentials.envVars` entry.

    settings-reference `sandbox.credentials.envVars`: "The `name` must start with
    a letter or underscore and contain only letters, digits, and underscores."
    """
    import re

    parts = spec.split(":")
    if len(parts) > 3:
        raise SpecError(f"{spec!r}: expected NAME[:deny|mask[:host,host]]")
    name = parts[0]
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
        raise SpecError(
            f"{name!r}: a variable name must start with a letter or underscore and hold only "
            "letters, digits and underscores"
        )
    mode = parts[1] if len(parts) > 1 and parts[1] else "deny"
    if mode not in ("deny", "mask"):
        raise SpecError(f"{spec!r}: mode must be deny or mask")
    entry = {"name": name, "mode": mode}
    if len(parts) == 3:
        if mode != "mask":
            raise SpecError(f"{spec!r}: hosts apply only to mask entries")
        hosts = [h.strip() for h in parts[2].split(",") if h.strip()]
        for host in hosts:
            check_domain(host)
        if hosts:
            entry["injectHosts"] = hosts
    return entry


def check_domain(domain: str) -> str:
    import re

    if not re.match(r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?$", domain):
        raise SpecError(f"{domain!r} does not look like a domain")
    return domain


# -- blocks ----------------------------------------------------------------------


def sandbox_block(env_vars=None, domains=None) -> dict:
    """The sandbox block for user or managed settings.

    `mask` entries bring `network.tlsTerminate: {}` (experimental; "`mask`
    credential substitution requires it") and add their `injectHosts` to
    `network.allowedDomains`, because "each `injectHosts` host must also be
    reachable through `network.allowedDomains`".
    """
    env_vars = list(env_vars or [])
    allowed = []
    for domain in domains or []:
        if domain not in allowed:
            allowed.append(domain)
    has_mask = any(entry.get("mode") == "mask" for entry in env_vars)
    for entry in env_vars:
        for host in entry.get("injectHosts", []):
            if host not in allowed:
                allowed.append(host)
    block = {}
    for key, value in SANDBOX_STRICT_BOOLEANS:
        block[key] = value
    network = {}
    if allowed:
        network["allowedDomains"] = allowed
    if has_mask:
        network["tlsTerminate"] = {}
    if network:
        block["network"] = network
    credentials = {"files": copy.deepcopy(SANDBOX_CREDENTIAL_FILES)}
    if env_vars:
        credentials["envVars"] = copy.deepcopy(env_vars)
    block["credentials"] = credentials
    return block


def project_deny_read(found=()) -> list:
    """`sandbox.filesystem.denyRead` for a project: the fixed list, then `./NAME` for each secret file found."""
    out = list(PROJECT_SANDBOX_DENY_READ)
    for rel in found:
        entry = "./" + str(rel).rstrip("/")
        if entry not in out:
            out.append(entry)
    return out


def project_additions(found=()) -> dict:
    """What `--target project` adds to `.claude/settings.json`; `found` are secret files setup found in the project."""
    return {
        "permissions": {"deny": list(PROJECT_DENY), "ask": list(ASK)},
        "sandbox": {"filesystem": {"denyRead": project_deny_read(found)}},
    }


def user_additions(
    env_vars=None, domains=None, block_outside_reads: bool = False, disable_file_mentions: bool = False
) -> dict:
    """What `--target user` adds to `~/.claude/settings.json`."""
    permissions = {"deny": list(HOME_READ_DENY) + list(RUNTIME_READ_DENY) + list(PROC_READ_DENY)}
    if block_outside_reads:
        permissions[BLOCK_OUTSIDE_READS] = True
    sandbox = sandbox_block(env_vars, domains)
    sandbox["credentials"]["preset"] = CREDENTIALS_PRESET
    out = {"permissions": permissions, "sandbox": sandbox}
    if disable_file_mentions:
        out["env"] = {DISABLE_FILE_MENTIONS: "1"}
    return out


def marketplace_entry(ref=None) -> dict:
    source = {"source": "github", "repo": GITHUB_REPO}
    if ref:
        source["ref"] = ref
    return {"source": source}


def managed_settings(
    ref: str = REF_PLACEHOLDER, env_vars=None, domains=None, block_outside_reads: bool = False
) -> dict:
    """A complete managed-settings.json for an organisation (print-only).

    Key names and shapes: plugins/org "Require a marketplace and its plugins"
    (`extraKnownMarketplaces`, `enabledPlugins`), plugins/marketplace-reference
    (`ref`), settings-reference (`permissions`, `sandbox`, `pluginConfigs`) and
    plugins/mods/admin (`allowManagedModsOnly`). `blockReadsOutsideWorkingDirectories`
    has scope "Any file", so in managed settings it applies to everyone; it is
    therefore opt-in (`block_outside_reads`, setup's `--block-outside-reads`) and
    listed with the optional locks in templates/README.md, not in the template.
    """
    permissions = {"deny": list(PROJECT_DENY), "ask": list(ASK)}
    if block_outside_reads:
        permissions[BLOCK_OUTSIDE_READS] = True
    return {
        "extraKnownMarketplaces": {MARKETPLACE_NAME: marketplace_entry(ref)},
        "enabledPlugins": {PLUGIN_ID: True},
        "permissions": permissions,
        "sandbox": sandbox_block(env_vars, domains),
        "pluginConfigs": {
            BUILTIN_GUARD_ID: {"options": {"allowManagedModsOnly": True}},
            PLUGIN_ID: {"options": copy.deepcopy(PLUGIN_OPTIONS_EXAMPLE)},
        },
    }


def team_repo_snippet() -> dict:
    """Project `.claude/settings.json` keys that offer the plugin to a team.

    This does not install it: "Setting `enabledPlugins` in the repository doesn't
    install the plugin" (plugins/org), so each clone runs `INSTALL_COMMAND`.
    """
    return {
        "extraKnownMarketplaces": {MARKETPLACE_NAME: marketplace_entry()},
        "enabledPlugins": {PLUGIN_ID: True},
    }


def project_settings_template() -> dict:
    out = {"$schema": SCHEMA_URL}
    out.update(project_additions())
    return out


def user_settings_template() -> dict:
    out = {"$schema": SCHEMA_URL}
    out.update(user_additions())
    return out


def managed_settings_template() -> dict:
    return managed_settings()


def dump(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_templates() -> dict:
    """`templates/<name>` -> exact file text."""
    return {
        "project-settings.json": dump(project_settings_template()),
        "user-settings.json": dump(user_settings_template()),
        "managed-settings.json": dump(managed_settings_template()),
        "team-repo-snippet.json": dump(team_repo_snippet()),
    }


def _main(argv) -> int:
    root = Path(__file__).resolve().parents[2] / "templates"
    if argv[1:] != ["--write-templates"]:
        sys.stderr.write("usage: catalogue.py --write-templates\n")
        return 2
    root.mkdir(exist_ok=True)
    for name, text in render_templates().items():
        (root / name).write_text(text, encoding="utf-8")
        print(f"wrote templates/{name}")
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(_main(sys.argv))
