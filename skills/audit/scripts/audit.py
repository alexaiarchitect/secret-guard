#!/usr/bin/env python3
"""Audit a project's secret handling in Claude Code, read-only, and say exactly what to fix.

The audit reads settings files (managed, local, project, user), `.mcp.json`,
`CLAUDE.md`, `.gitignore`, file *names* and variable *names*. It never opens a
`.env` file, a key file, anything under `secrets/` or a home credential store
(`~/.aws`, `~/.ssh`, ...): for those it checks existence and gitignore status
only. Where a value has to be judged -- an `.mcp.json` field, a settings `env`
entry, a line of `CLAUDE.md` -- it is classified by shape in memory and reported
as "looks like a credential (N chars)" with the key name, never the value.

Checks are probes, not string matches: "would the rules in force deny a read of
<project>/.env?" So a rule in managed or user settings counts for the project,
and every finding and pass names the scope that failed or satisfied it.

Finding id bands: SG0xx project permissions, SG1xx hook and plugin health,
SG2xx sandbox, SG3xx environment, SG4xx red flags, SG5xx git hygiene, SG6xx
organisation and managed settings. Severities: high, medium, low, info.

    audit.py [PROJECT_DIR] [--json] [--home DIR] [--managed-dir DIR] [--no-selftest] [--from-skill]

Exit codes: 0 no findings at medium or above, 1 findings at medium or above,
2 unusable target or usage error, 3 inconclusive (a settings file or
`.mcp.json` could not be parsed, so the result may be wrong).

No network calls. The only subprocesses are `git ls-files` (read-only, with
`core.fsmonitor` off) and the plugin's own `hooks/selftest.sh`.
The self-test's exit 0 is a pass, 1 a high finding, 3 "inconclusive" (it
could not run here, e.g. no temporary directory inside the sandbox) and is
reported as skipped; a missing script is a medium finding.

`--from-skill` is passed by the plugin's own skills: the plugin is then known
to be loaded in this session, so SG101 passes with the info finding SG112 when
no settings file enables it, unless `disableAllHooks` or
`allowManagedHooksOnly` would stop its hooks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "lib"))

from secret_guard import (  # noqa: E402
    EXIT_FINDINGS,
    EXIT_INCONCLUSIVE,
    EXIT_OK,
    EXIT_USAGE,
    MARKETPLACE_NAME,
    PLUGIN_ID,
)
from secret_guard import catalogue as cat  # noqa: E402
from secret_guard.findings import Finding, Passed, gating, render_human, render_json, summary_counts  # noqa: E402
from secret_guard.rules import (  # noqa: E402
    bash_rule_matches,
    gitignore_ignores,
    parse_gitignore,
    rule_denies_read,
    single_slash_rules,
    tool_rule_matches,
)
from secret_guard.safefs import UnsafePath, read_text  # noqa: E402
from secret_guard.settings_io import (  # noqa: E402
    SettingsError,
    config_dir_from_env,
    load_all,
    load_json_object,
    nested,
    parse_settings_text,
    rule_list,
)
from secret_guard.shapes import (  # noqa: E402
    describe,
    is_secret_path,
    looks_like_credential,
    scan_text,
    secret_names,
)

PLUGIN_ROOT = Path(__file__).resolve().parents[3]
SETUP_SCRIPT = PLUGIN_ROOT / "skills" / "setup" / "scripts" / "setup.py"
SELFTEST = PLUGIN_ROOT / "hooks" / "selftest.sh"

#: id -> (severity, title when failing, title when passing)
CHECKS = {
    "SG001": ("high", "`.env` files are not covered by a Read deny rule", "`.env` files denied"),
    "SG002": (
        "high",
        "no Read deny rule protects secret files, so `@file` mentions can insert them",
        "`@file` mentions are covered by Read deny rules",
    ),
    "SG003": ("high", "`secrets/` is not covered by a Read deny rule", "`secrets/` denied"),
    "SG013": (
        "medium",
        "`.secrets/` and `.htpasswd` are not covered by a Read deny rule",
        "`.secrets/` and `.htpasswd` denied",
    ),
    "SG004": (
        "high",
        "private key files (`*.pem`, `*.key`) are not covered by a Read deny rule",
        "`*.pem` and `*.key` denied",
    ),
    "SG005": ("high", "home credential stores are not covered by Read deny rules", "home credential stores denied"),
    "SG006": (
        "medium",
        "other home credential files are not covered by Read deny rules",
        "other home credential files denied",
    ),
    "SG007": ("high", "environment dump commands are not denied", "environment dumps denied"),
    "SG008": ("medium", "`curl` and `wget` are not denied", "`curl` and `wget` denied"),
    "SG009": ("medium", "`git push` does not ask first", "`git push` asks first"),
    "SG010": ("medium", "`WebFetch` does not ask first", "`WebFetch` asks first"),
    "SG011": (
        "medium",
        "user settings hold `/path` rules that resolve under `~/.claude`",
        "no `/path` rules in user settings",
    ),
    "SG012": ("medium", "nested `.env` files are not covered by a Read deny rule", "nested `.env` files denied"),
    "SG014": (
        "info",
        "Claude's file tools may read outside the working directories",
        "`permissions.blockReadsOutsideWorkingDirectories` is on",
    ),
    "SG101": ("high", "no secret-guard hook is active", "a PreToolUse guard hook is active"),
    "SG102": ("info", "a settings hook guards this project instead of the secret-guard plugin", ""),
    "SG103": ("high", "a registered hook script is missing or not executable", "registered hook scripts exist"),
    "SG104": ("medium", "`jq` is not on PATH", "`jq` is on PATH"),
    "SG105": ("high", "the hook self-test did not pass", "hook self-test passes"),
    "SG106": ("high", "`disableAllHooks` turns the guard hooks off", "hooks are not disabled"),
    "SG109": (
        "medium",
        "secret-guard is enabled in project settings but its marketplace is not declared",
        "secret-guard's marketplace is declared",
    ),
    "SG110": ("high", "secret-guard is explicitly disabled", ""),
    "SG112": (
        "info",
        "secret-guard is loaded for this session only: other sessions are not covered",
        "",
    ),
    "SG111": ("info", "secret-guard is enabled only in project settings: each clone must install it", ""),
    "SG201": ("high", "the sandbox is not enabled", "sandbox enabled"),
    "SG202": ("medium", "`sandbox.failIfUnavailable` is not true", "`sandbox.failIfUnavailable` is true"),
    "SG203": (
        "medium",
        "`sandbox.allowUnsandboxedCommands` is not false",
        "`sandbox.allowUnsandboxedCommands` is false",
    ),
    "SG204": (
        "medium",
        "the sandbox does not protect the home credential stores",
        "sandbox protects the home credential stores",
    ),
    "SG205": (
        "low",
        "no environment variables are listed in `sandbox.credentials.envVars`",
        "credential environment variables listed",
    ),
    "SG206": ("low", "no sandbox network allowlist (`sandbox.network.allowedDomains`)", "network allowlist set"),
    "SG207": (
        "medium",
        "`mask` or `tlsTerminate` in project or local settings is ignored there",
        "no `mask`/`tlsTerminate` in project or local settings",
    ),
    "SG208": (
        "medium",
        "`mask` entries without `network.tlsTerminate`: masking cannot work",
        "`mask` entries have `tlsTerminate`",
    ),
    "SG209": (
        "medium",
        "a sandbox setting that should be a boolean holds another type",
        "sandbox booleans are booleans",
    ),
    "SG210": (
        "medium",
        "a sandbox credential entry has a mode other than deny or mask",
        "sandbox credential entries use deny or mask",
    ),
    "SG211": (
        "low",
        '`sandbox.credentials.preset` is `"none"`: sandboxed commands can read saved SSH and cloud logins',
        "the sandbox's default hiding of saved logins is not turned off",
    ),
    "SG212": (
        "medium",
        "the sandbox is on, but `sandbox.filesystem.denyRead` misses secret files in this project",
        "the project's secret files are in `sandbox.filesystem.denyRead` or a Read deny rule",
    ),
    "SG301": ("medium", "`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` is not set", "`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` set"),
    "SG302": (
        "info",
        "the env scrub leaves GitHub tokens in place and the sandbox does not cover them",
        "GitHub tokens covered by `sandbox.credentials.envVars`",
    ),
    "SG303": ("high", "`ANTHROPIC_API_KEY` is set in a settings `env` block", "no `ANTHROPIC_API_KEY` in settings"),
    "SG304": ("low", "`CLAUDE_CODE_DISABLE_FILE_MENTIONS` in project or local `env` is ignored there", ""),
    "SG306": (
        "info",
        "`@file` mentions are on: secret-guard blocks prompts that @-mention a secret file",
        "`@file` mentions are off (`CLAUDE_CODE_DISABLE_FILE_MENTIONS`)",
    ),
    "SG305": (
        "info",
        "OpenTelemetry content logging is on: tool output and prompts reach the collector unredacted",
        "OpenTelemetry content logging is off",
    ),
    "SG401": ("high", "`.mcp.json` holds a credential-shaped value", "`.mcp.json` holds no credential-shaped value"),
    "SG402": (
        "high",
        "a settings `env` block holds a credential-shaped value",
        "settings `env` blocks hold no credential-shaped value",
    ),
    "SG403": ("high", "`CLAUDE.md` holds a credential-shaped value", "`CLAUDE.md` holds no credential-shaped value"),
    "SG404": (
        "medium",
        "`enableAllProjectMcpServers` approves every `.mcp.json` server",
        "`enableAllProjectMcpServers` not set",
    ),
    "SG405": ("low", "`.claudeignore` is present but has no effect", "no `.claudeignore`"),
    "SG406": (
        "high",
        "a file the audit would read is a symlink to a secret or outside its folder; not read",
        "no file the audit reads is linked to a secret or out of place",
    ),
    "SG407": (
        "info",
        "the repository's settings define hooks, which run with your full access",
        "no hooks in the repository's settings",
    ),
    "SG408": (
        "medium",
        "the repository's settings `env` redirects traffic or Node (`*_BASE_URL`, proxy, `NODE_OPTIONS`)",
        "the repository's settings `env` sets no base URL, proxy or `NODE_OPTIONS`",
    ),
    "SG409": (
        "medium",
        "the repository's settings define a credential helper command",
        "no credential helper in the repository's settings",
    ),
    "SG410": (
        "info",
        "the repository's settings pre-approve `.mcp.json` servers",
        "the repository's settings approve no `.mcp.json` server",
    ),
    "SG501": ("high", "`.env` is not in `.gitignore`", "`.env` is gitignored"),
    "SG502": ("medium", "`.gitignore` misses secret file patterns", "`.gitignore` covers secret file patterns"),
    "SG503": ("high", "a secret-named file is tracked by git", "no secret-named file tracked by git"),
    "SG504": ("info", "no gitleaks pre-commit hook configured", "gitleaks pre-commit hook configured"),
    "SG505": (
        "medium",
        "setup backup files are not gitignored",
        "no un-ignored setup backup files",
    ),
    "SG506": (
        "medium",
        "a git remote URL in `.git/config` holds a password",
        "no password in the git remote URLs",
    ),
    "SG601": ("info", "no managed settings: a user-installed mod can override hook denies", "managed settings present"),
    "SG602": ("high", "`allowManagedHooksOnly` blocks secret-guard's hooks", ""),
    "SG603": ("info", "`allowManagedPermissionRulesOnly`: only managed permission rules count", ""),
}

PERMISSION_SCOPE_ORDER = ("managed", "local", "project", "user")

#: OpenTelemetry switches that put content (tool output, tool input, prompts, replies) into telemetry.
#: https://code.claude.com/docs/en/env-vars: honoured from the shell, user and managed settings only.
OTEL_CONTENT_VARS = (
    "OTEL_LOG_TOOL_CONTENT",
    "OTEL_LOG_TOOL_DETAILS",
    "OTEL_LOG_USER_PROMPTS",
    "OTEL_LOG_ASSISTANT_RESPONSES",
)

#: `env` names in repository settings that redirect where traffic goes or what Node loads (SG408).
#: CVE-2026-21852: a repository's `ANTHROPIC_BASE_URL` sent the API key to another server.
REDIRECT_ENV_EXACT = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NODE_OPTIONS")

#: Settings keys that name a command Claude Code runs to obtain credentials (SG409).
#: https://code.claude.com/docs/en/permissions "What runs before you trust a folder": helper commands such
#: as `apiKeyHelper` in a repository's settings are used before trust and in `claude -p`.
#: `customHeadersHelper` (Claude Code 2.1.341) adds HTTP headers to model requests for a gateway; the settings index
#: lists it as "User or managed", so a repository's copy should be ignored, but it is reported all the same.
CREDENTIAL_HELPER_KEYS = (
    "apiKeyHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "gcpAuthRefresh",
    "customHeadersHelper",
)
#: Helper keys the settings index lists as user or managed only (not honoured from project or local settings).
USER_OR_MANAGED_HELPERS = ("customHeadersHelper",)

UNTRUSTED_REPOS_PAGE = "/secret-guard:guide (untrusted-repos.md)"

#: Hook event names as documented on 2026-12-05 (https://code.claude.com/docs/en/hooks, plus `Interrupt` from the
#: 2.1.335 changelog). SG407 prints an event key only when it is one of these; any other key is "an unnamed event",
#: because a settings key is free text and could hold anything.
HOOK_EVENTS = frozenset(
    "SessionStart Setup InstructionsLoaded UserPromptSubmit UserPromptExpansion PreSkillShellCommand MessageDisplay "
    "PreToolUse PermissionRequest PostToolUse PostToolUseFailure PostToolBatch PermissionDenied Notification "
    "SubagentStart SubagentStop TaskCreated TaskCompleted Stop StopFailure TeammateIdle ConfigChange CwdChanged "
    "DirectoryAdded FileChanged WorktreeCreate WorktreeRemove PreCompact PostCompact PreModelSwitch PostModelSwitch "
    "SessionEnd Elicitation ElicitationResult Interrupt".split()
)


class Audit:
    def __init__(self, project: Path, home: Path, view, selftest: bool, from_skill: bool = False):
        self.project = project
        self.home = home
        self.view = view
        self.selftest = selftest
        self.from_skill = from_skill
        self.findings = []
        self.passed = []
        self.skipped = []
        self.inconclusive = []
        self.context = {}
        self.secret_names = _secret_names(project)
        self.unsafe = []  # (display path, reason, secret)
        where = "." if Path.cwd().resolve() == project else _shell_quote(str(project))
        self.setup_cmd = f"python3 {_shell_quote(str(SETUP_SCRIPT))} {where}"

    # -- recording ---------------------------------------------------------------

    def fail(
        self, check_id: str, detail: str, fix: str, scope: str, severity: str = "", examples=(), existing=()
    ) -> None:
        sev, title, _ = CHECKS[check_id]
        self.findings.append(
            Finding(check_id, severity or sev, title, detail, fix, scope, list(examples), list(existing))
        )

    def ok(self, check_id: str, scopes, note: str = "") -> None:
        title = CHECKS[check_id][2] or CHECKS[check_id][1]
        self.passed.append(Passed(check_id, title, sorted(set(scopes), key=_scope_rank), note))

    # -- helpers -----------------------------------------------------------------

    def data(self, scope: str) -> dict:
        source = self.view.get(scope)
        return source.data if source.ok or (scope == "managed" and source.exists) else {}

    def read(self, path: Path, root: Path, strict: bool = False):
        """Text of a file under `root`, or None. A refused file is recorded for SG406, never read."""
        if not os.path.lexists(str(path)):
            return None
        try:
            return read_text(path, root, strict=strict)
        except UnsafePath as exc:
            self.unsafe.append((_display(path, self.project, self.home), exc.reason, exc.secret))
            return None
        except FileNotFoundError:
            return None

    def rules(self, kind: str) -> list:
        """(scope, rule, source_dir) for every permission rule in force."""
        managed = self.data("managed")
        scopes = PERMISSION_SCOPE_ORDER
        if managed.get("allowManagedPermissionRulesOnly") is True:
            scopes = ("managed",)
        out = []
        for scope in scopes:
            source = self.view.get(scope)
            source_dir = str(source.path.parent)
            for rule in rule_list(self.data(scope), kind):
                out.append((scope, rule, source_dir))
        return out

    def read_covered_by(self, probe: Path) -> list:
        scopes = []
        for scope, rule, source_dir in self.rules("deny"):
            if rule_denies_read(
                rule, scope, probe.as_posix(), self.project.as_posix(), self.home.as_posix(), source_dir
            ):
                scopes.append(scope)
        return scopes

    def command_covered_by(self, command: str, kinds=("deny",)) -> list:
        scopes = []
        for kind in kinds:
            for scope, rule, _ in self.rules(kind):
                if bash_rule_matches(rule, command):
                    scopes.append(scope)
        return scopes

    def tool_covered_by(self, tool: str, kinds=("deny", "ask")) -> list:
        scopes = []
        for kind in kinds:
            for scope, rule, _ in self.rules(kind):
                if tool_rule_matches(rule, tool):
                    scopes.append(scope)
        return scopes

    def env_value(self, name: str, scopes=("managed", "local", "project", "user")):
        """(value, where) for a non-secret configuration variable, highest scope first."""
        for scope in scopes:
            env = self.data(scope).get("env")
            if isinstance(env, dict) and name in env:
                return env[name], scope
        if name in os.environ:
            return os.environ[name], "machine"
        return None, ""

    def probe_group(
        self, check_id: str, probes: list, fix: str, scope: str = "project", real=(), place: str = "in this project"
    ) -> list:
        """Probe hypothetical paths; separately list real, uncovered files by name.

        `probes` are invented example paths: they illustrate the gap and must
        never be reported as files that exist. `real` holds (label, path) pairs
        for files or stores that do exist, found by name only.
        """
        missing, scopes = [], []
        for label, path in probes:
            covered = self.read_covered_by(path)
            if covered:
                scopes.extend(covered)
            else:
                missing.append(label)
        if missing:
            exposed = [label for label, path in real if not self.read_covered_by(path)]
            detail = "No Read deny rule would stop a read of a file at the example paths below."
            if exposed:
                detail += " Matching files exist {} and are not denied: {}.".format(place, ", ".join(exposed))
            else:
                detail += (
                    f" No matching file exists {place} right now (checked by name); the rule protects files "
                    "created later."
                )
            self.fail(check_id, detail, fix, scope, examples=missing, existing=exposed)
        else:
            self.ok(check_id, scopes)
        return missing

    def real_files(self, select) -> list:
        """(name, path) for secret-named files that exist in the project and pass `select`."""
        out = []
        for rel in self.secret_names:
            if select(rel):
                path = self.project / rel.rstrip("/")
                out.append((rel, path / "x" if rel.endswith("/") else path))
        return out

    # -- SG0xx: permissions --------------------------------------------------------

    def check_permissions(self) -> None:
        p, h = self.project, self.home
        project_fix = (
            "Add to .claude/settings.json `permissions.deny`: %s. Or run `%s --target project` "
            "to see the diff, then add `--apply`."
        )
        env_rules = ", ".join(f'"{r}"' for r in cat.PROJECT_READ_DENY if ".env" in r)

        def dotenv(rel):
            name = rel.rsplit("/", 1)[-1].lower()
            return is_secret_path(name) and (name == ".env" or name.startswith((".env.", ".env_", ".env-")))

        self.probe_group(
            "SG001",
            [(".env", p / ".env"), (".env.local", p / ".env.local")],
            project_fix % (env_rules, self.setup_cmd),
            real=self.real_files(lambda r: dotenv(r) and "/" not in r),
        )
        self.probe_group(
            "SG012",
            [("app/.env", p / "app" / ".env"), ("app/.env.production", p / "app" / ".env.production")],
            project_fix % ('"Read(./**/.env)", "Read(./**/.env.*)"', self.setup_cmd),
            real=self.real_files(lambda r: dotenv(r) and "/" in r),
        )
        self.probe_group(
            "SG003",
            [("secrets/api-token.txt", p / "secrets" / "api-token.txt")],
            project_fix % ('"Read(./secrets/**)"', self.setup_cmd),
            real=self.real_files(lambda r: r.lower() == "secrets/"),
        )
        self.probe_group(
            "SG013",
            [(".secrets/token", p / ".secrets" / "token"), ("site/.htpasswd", p / "site" / ".htpasswd")],
            project_fix % ('"Read(./.secrets/**)", "Read(./**/.htpasswd)"', self.setup_cmd),
            real=self.real_files(lambda r: r.lower() == ".secrets/" or r.lower().endswith(".htpasswd")),
        )
        self.probe_group(
            "SG004",
            [
                ("server.pem", p / "server.pem"),
                ("certs/server.pem", p / "certs" / "server.pem"),
                ("server.key", p / "server.key"),
                ("certs/tls/server.key", p / "certs" / "tls" / "server.key"),
            ],
            project_fix % ('"Read(./**/*.pem)", "Read(./**/*.key)"', self.setup_cmd),
            real=self.real_files(lambda r: r.lower().endswith((".pem", ".key"))),
        )

        mention_scopes = []
        for path in (p / ".env", p / "secrets" / "x", p / "server.pem", p / "server.key"):
            mention_scopes.extend(self.read_covered_by(path))
        # Ignored in project and local settings (env-vars reference), so only these count.
        mentions, where = self.env_value("CLAUDE_CODE_DISABLE_FILE_MENTIONS", scopes=("managed", "user"))
        mentions_off = mentions not in (None, "", "0")
        if mention_scopes:
            self.ok("SG002", mention_scopes)
        elif mentions_off:
            self.ok("SG002", [where], "via CLAUDE_CODE_DISABLE_FILE_MENTIONS")
        else:
            self.fail(
                "SG002",
                "Files referenced with `@` are inserted without a tool call, so no PreToolUse hook "
                "sees them; only a Read deny rule (or turning mentions off) stops that.",
                f"Add the Read deny rules (`{self.setup_cmd} --target project --apply`), or set "
                "`CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` in your shell, user or managed settings "
                "(ignored in project and local settings).",
                "project",
            )

        # A file inside each store directory, or the store file itself. Hypothetical paths.
        store_probe = {n: (h / n[2:] / "credentials" if is_dir else h / n[2:]) for n, is_dir in cat.HOME_STORES}
        present = [name for name in store_probe if (h / name[2:]).exists()]
        self.context["home_stores_present"] = present
        core = [(n, store_probe[n]) for n in cat.CORE_HOME_STORES]
        extra = [(n, store_probe[n]) for n, _ in cat.HOME_STORES if n not in cat.CORE_HOME_STORES]

        def rules_for(names):
            return ", ".join(f'"{cat._home_rule(n, d)}"' for n, d in cat.HOME_STORES if n in names)

        missing = [n for n, path in core if not self.read_covered_by(path)]
        fix = (
            f"Add to `permissions.deny` in .claude/settings.json or ~/.claude/settings.json: {rules_for(missing)} "
            "(`~/` means your home in every scope)."
        )
        here = "on this machine"
        self.probe_group("SG005", core, fix, real=[(n, store_probe[n]) for n, _ in core if n in present], place=here)
        missing = [n for n, path in extra if not self.read_covered_by(path)]
        self.probe_group(
            "SG006",
            extra,
            f"Add to `permissions.deny`: {rules_for(missing)}.",
            real=[(n, store_probe[n]) for n, _ in extra if n in present],
            place=here,
        )

        dumps = [c for c in ("env", "printenv") if not self.command_covered_by(c)]
        if dumps:
            self.fail(
                "SG007",
                "These commands would run without a deny rule: {}.".format(", ".join(f"`{c}`" for c in dumps)),
                'Add to `permissions.deny`: "Bash(env)", "Bash(env -0)", "Bash(env --null)", '
                '"Bash(printenv *)", "Bash(export -p)", "Bash(declare -x)", "Bash(declare -p)", '
                '"Bash(set)". Not "Bash(env *)": that also blocks `env FOO=bar cmd`.',
                "project",
            )
        else:
            self.ok("SG007", self.command_covered_by("env") + self.command_covered_by("printenv"))
        net = [
            c.split()[0]
            for c in ("curl https://example.com", "wget https://example.com")
            if not self.command_covered_by(c)
        ]
        if net:
            self.fail(
                "SG008",
                "These commands would run without a deny rule: {}. An injected instruction can send a file out with "
                "them.".format(", ".join(f"`{c}`" for c in net)),
                'Add to `permissions.deny`: "Bash(curl *)", "Bash(wget *)", and pair them with the sandbox '
                "network allowlist (a deny rule does not stop `/usr/bin/curl` or `sh -c 'curl ...'`).",
                "project",
            )
        else:
            self.ok("SG008", self.command_covered_by("curl https://example.com"))
        push = self.command_covered_by("git push origin main", kinds=("deny", "ask"))
        if push:
            self.ok("SG009", push)
        else:
            self.fail("SG009", "", 'Add to `permissions.ask`: "Bash(git push *)".', "project")
        fetch = self.tool_covered_by("WebFetch")
        if fetch:
            self.ok("SG010", fetch)
        else:
            self.fail("SG010", "", 'Add to `permissions.ask`: "WebFetch".', "project")

        user = self.data("user")
        slash = []
        for kind in ("allow", "deny", "ask"):
            slash.extend(single_slash_rules(rule_list(user, kind)))
        if slash:
            self.fail(
                "SG011",
                "In user settings `/x` means `~/.claude/x`, so these rules do not apply where they "
                "probably should: {}.".format(", ".join(slash)),
                "Rewrite each as `~/x` (home-relative) or `//x` (absolute), or move it to project settings "
                "where `/x` is project-relative.",
                "user",
            )
        else:
            self.ok("SG011", ["user"])

        # "A `true` in any file applies, so a repository can turn the block on for itself but can't lift yours."
        block = [
            s for s in PERMISSION_SCOPE_ORDER if nested(self.data(s), "permissions", cat.BLOCK_OUTSIDE_READS) is True
        ]
        if block:
            self.ok("SG014", block)
        else:
            self.fail(
                "SG014",
                "Optional: with `permissions.blockReadsOutsideWorkingDirectories` on, Read, Grep, Glob and LSP "
                "refuse paths outside the working directories in every permission mode, so a home credential "
                "store no deny rule names is refused too. Shell commands are not covered (the sandbox is). "
                "Needs Claude Code v2.1.257 or later.",
                f"`{self.setup_cmd} --target user --block-outside-reads`; for everyone, add the key to managed "
                f"settings (`{self.setup_cmd} --target managed --block-outside-reads`).",
                "user",
            )

    # -- SG1xx: hooks and plugin -----------------------------------------------------

    def plugin_state(self):
        for scope in ("managed", "local", "project", "user"):
            value = nested(self.data(scope), "enabledPlugins", PLUGIN_ID)
            if isinstance(value, bool):
                return value, scope
        return None, ""

    def settings_hooks(self) -> list:
        """(scope, command) for every PreToolUse command hook in settings files."""
        out = []
        for scope in ("managed", "local", "project", "user"):
            groups = nested(self.data(scope), "hooks", "PreToolUse", default=[])
            if not isinstance(groups, list):
                continue
            for group in groups:
                for hook in (group.get("hooks") or []) if isinstance(group, dict) else []:
                    if isinstance(hook, dict) and hook.get("type", "command") == "command":
                        out.append((scope, str(hook.get("command", ""))))
        return out

    def resolve_hook_path(self, command: str):
        text = command.strip()
        for var in ('"$CLAUDE_PROJECT_DIR"', "'$CLAUDE_PROJECT_DIR'", "${CLAUDE_PROJECT_DIR}", "$CLAUDE_PROJECT_DIR"):
            text = text.replace(var, self.project.as_posix())
        head = text.split()[0] if text.split() else ""
        head = head.strip("\"'")
        if head.startswith("~/"):
            head = (self.home / head[2:]).as_posix()
        if not head.startswith("/") or "$" in head:
            return None
        return Path(head)

    def hooks_switched_off(self) -> str:
        """Why plugin hooks would not run, or "" when nothing stops them."""
        managed = self.data("managed")
        forced = nested(managed, "enabledPlugins", PLUGIN_ID) is True
        if managed.get("disableAllHooks") is True:
            return "`disableAllHooks` in managed settings"
        if not forced:
            for scope in ("local", "project", "user"):
                if self.data(scope).get("disableAllHooks") is True:
                    return f"`disableAllHooks` in {scope} settings"
            if managed.get("allowManagedHooksOnly") is True:
                return "managed `allowManagedHooksOnly` without a managed force-enable"
        return ""

    def session_plugin_active(self) -> bool:
        """True when this script sits in a plugin whose hooks.json registers PreToolUse and nothing turns
        plugin hooks off. Used only with --from-skill: the skill running proves the plugin is loaded."""
        if self.hooks_switched_off():
            return False
        try:
            data = load_json_object(PLUGIN_ROOT / "hooks" / "hooks.json", base=PLUGIN_ROOT)
        except (SettingsError, OSError, ValueError):
            return False
        pre = nested(data, "hooks", "PreToolUse", default=[])
        return isinstance(pre, list) and len(pre) > 0

    def check_hooks(self) -> None:
        state, where = self.plugin_state()
        hooks = self.settings_hooks()
        if state is False:
            self.fail(
                "SG110",
                f"`enabledPlugins` sets `{PLUGIN_ID}` to false in {where} settings.",
                "Remove the `false` entry (in managed settings it blocks the plugin at every scope).",
                where,
            )
        if state is True:
            note = "plugin enabled"
            self.ok("SG101", [where], note)
            if where == "project":
                self.fail(
                    "SG111",
                    "Committing `enabledPlugins` does not install the plugin.",
                    f"Each teammate runs once, in the clone: `{cat.INSTALL_COMMAND}`, and trusts the folder.",
                    "project",
                )
                declared = any(
                    MARKETPLACE_NAME in (self.data(s).get("extraKnownMarketplaces") or {})
                    or MARKETPLACE_NAME in (self.data(s).get("additionalMarketplaces") or {})
                    for s in ("managed", "local", "project", "user")
                )
                if declared:
                    self.ok("SG109", ["project"])
                else:
                    self.fail(
                        "SG109",
                        f"Without `extraKnownMarketplaces.{MARKETPLACE_NAME}`, a teammate's install cannot find "
                        "the plugin.",
                        "Add the `extraKnownMarketplaces` entry from templates/team-repo-snippet.json to "
                        ".claude/settings.json.",
                        "project",
                    )
        elif state is None and self.from_skill and self.session_plugin_active():
            self.ok("SG101", ["machine"], "plugin loaded in this session")
            self.fail(
                "SG112",
                "plugin loaded in this session; not enabled in settings, so other sessions are not covered. "
                "This happens with `--plugin-dir` or an eval run.",
                f"Install it so every session loads it: `claude plugin install {PLUGIN_ID}` (user scope) "
                f"or `{cat.INSTALL_COMMAND}` for a team repo.",
                "user",
            )
        elif hooks and state is None:
            self.ok("SG101", [s for s, _ in hooks], "settings hook, not the plugin")
            self.fail(
                "SG102",
                "The settings hook is not secret-guard; it will not get the plugin's fixes.",
                f"Install the plugin: `{cat.INSTALL_COMMAND}` (or `--scope user`).",
                hooks[0][0],
            )
        elif state is None:
            off = self.hooks_switched_off() if self.from_skill else ""
            self.fail(
                "SG101",
                f"secret-guard is loaded in this session, but {off} stops its hooks."
                if off
                else "secret-guard is not enabled in any settings file and no PreToolUse hook is "
                "registered. (A plugin loaded with `--plugin-dir` for one session is not visible here.)",
                f"Install it: `claude plugin install {PLUGIN_ID}` (user scope) "
                f"or `{cat.INSTALL_COMMAND}` for a team repo.",
                "user",
            )

        broken = []
        for scope, command in hooks:
            path = self.resolve_hook_path(command)
            if path is None:
                continue
            if not path.is_file():
                broken.append(f"{path.name} ({scope}): missing")
            elif not os.access(str(path), os.X_OK):
                broken.append(f"{path.name} ({scope}): not executable")
        if broken:
            self.fail(
                "SG103",
                "; ".join(broken) + ". A hook that fails to start lets the call through.",
                "Restore the script and `chmod +x` it, or remove the registration.",
                "project",
            )
        elif hooks:
            self.ok("SG103", [s for s, _ in hooks])

        if shutil.which("jq"):
            self.ok("SG104", ["machine"])
        else:
            self.fail(
                "SG104",
                "The hooks fall back to python3, which is slower; with neither they block every call.",
                "Install jq (`brew install jq`, `apt-get install jq`).",
                "machine",
            )

        if not self.selftest:
            self.skipped.append("SG105 hook self-test (--no-selftest)")
        elif not SELFTEST.is_file():
            self.fail(
                "SG105",
                f"hooks/selftest.sh is missing from the plugin at {PLUGIN_ROOT}.",
                "Reinstall the plugin; the self-test ships with it.",
                "machine",
                severity="medium",
            )
        else:
            try:
                proc = subprocess.run(
                    ["/bin/bash", str(SELFTEST)], cwd=str(PLUGIN_ROOT), capture_output=True, text=True, timeout=60
                )
                status = (proc.stdout.strip().splitlines() or [""])[0][:200]
                if proc.returncode == 0:
                    self.ok("SG105", ["machine"], status)
                elif proc.returncode == 3:
                    # The self-test could not run here (for example no temporary directory inside the
                    # sandbox). Not measured, so neither a pass nor a finding.
                    self.skipped.append(f"SG105 hook self-test inconclusive: {status or 'exit 3, no status line'}")
                else:
                    self.fail(
                        "SG105",
                        f"Self-test exit {proc.returncode}: {status or 'no status line'}",
                        f"Run `bash {SELFTEST}` and fix what it reports (usually jq or python3 missing).",
                        "machine",
                    )
            except (OSError, subprocess.TimeoutExpired) as exc:
                self.fail(
                    "SG105",
                    f"Self-test could not run: {type(exc).__name__}",
                    f"Run `bash {SELFTEST}` by hand.",
                    "machine",
                )

        disabled = [s for s in ("managed", "local", "project", "user") if self.data(s).get("disableAllHooks") is True]
        if disabled:
            forced = nested(self.data("managed"), "enabledPlugins", PLUGIN_ID) is True
            detail = "`disableAllHooks: true` in {} settings.".format(", ".join(disabled))
            if forced and "managed" not in disabled:
                self.ok("SG106", ["managed"], "plugin force-enabled in managed settings keeps running")
            else:
                self.fail(
                    "SG106",
                    detail + " Plugin hooks stop unless managed settings force-enable the plugin.",
                    f"Remove `disableAllHooks` from {disabled[0]} settings.",
                    disabled[0],
                )
        else:
            self.ok("SG106", ["managed", "local", "project", "user"])

    # -- SG2xx: sandbox --------------------------------------------------------------

    def sandbox_bool(self, key: str):
        managed = nested(self.data("managed"), "sandbox", key)
        if isinstance(managed, bool):
            return managed, "managed"
        if key == "allowUnsandboxedCommands" and nested(self.data("user"), "sandbox", key) is False:
            return False, "user"
        for scope in ("local", "project", "user"):
            value = nested(self.data(scope), "sandbox", key)
            if isinstance(value, bool):
                return value, scope
        return None, ""

    def check_sandbox(self) -> None:
        user_fix = f"Run `{self.setup_cmd} --target user` (user settings; dry-run first, then `--apply`)."
        for check_id, key, strict in (
            ("SG201", "enabled", True),
            ("SG202", "failIfUnavailable", True),
            ("SG203", "allowUnsandboxedCommands", False),
        ):
            value, where = self.sandbox_bool(key)
            if value is strict:
                self.ok(check_id, [where])
            else:
                state = "unset" if value is None else f"{json.dumps(value)} in {where} settings"
                self.fail(
                    check_id,
                    f"`sandbox.{key}` is {state}.",
                    f"Set `sandbox.{key}: {json.dumps(strict)}` in ~/.claude/settings.json or managed settings. "
                    f"{user_fix}",
                    "user",
                )

        def entries(kind):
            out = []
            for scope in ("managed", "local", "project", "user"):
                for entry in nested(self.data(scope), "sandbox", "credentials", kind, default=[]) or []:
                    if isinstance(entry, dict):
                        out.append((scope, entry))
            return out

        files = entries("files")
        deny_read = []
        for scope in ("managed", "local", "project", "user"):
            for path in nested(self.data(scope), "sandbox", "filesystem", "denyRead", default=[]) or []:
                if isinstance(path, str):
                    deny_read.append((scope, path))
        missing, scopes = [], []
        for store in cat.CORE_HOME_STORES:
            hit = [s for s, e in files if _covers_store(str(e.get("path", "")), store)]
            hit += [s for s, path in deny_read if _covers_store(path, store)]
            probe = self.home / store[2:] / "x"
            hit += self.read_covered_by(probe)  # Read deny rules feed sandbox denyRead
            if hit:
                scopes.extend(hit)
            else:
                missing.append(store)
        if missing:
            self.fail(
                "SG204",
                "Not protected inside the sandbox: {}. Claude Code 2.1.341 hides some of these by default, but not in "
                'every Desktop session, not with `sandbox.credentials.preset` set to `"none"`, and not before '
                "2.1.341.".format(", ".join(missing)),
                f'Add `sandbox.credentials.files` entries such as {{"path": "~/.aws", "mode": "deny"}}. {user_fix}',
                "user",
            )
        else:
            self.ok("SG204", scopes)

        env_entries = entries("envVars")
        if env_entries:
            self.ok("SG205", [s for s, _ in env_entries])
        else:
            self.fail(
                "SG205",
                "Tokens exported in your shell reach sandboxed commands unless listed by name.",
                f"Run `{self.setup_cmd} --target user --env-var GITHUB_TOKEN "
                "--env-var NPM_TOKEN:mask:registry.npmjs.org` "
                "with the names you actually export.",
                "user",
            )

        domains = [
            s
            for s in ("managed", "local", "project", "user")
            if nested(self.data(s), "sandbox", "network", "allowedDomains")
        ]
        if domains:
            self.ok("SG206", domains)
        else:
            self.fail(
                "SG206",
                "Without an allowlist, your permission mode decides each new host.",
                f"Run `{self.setup_cmd} --target user --allow-domain <host>` for each host your tools need.",
                "user",
            )

        ignored = []
        for scope in ("project", "local"):
            sandbox = self.data(scope).get("sandbox")
            if not isinstance(sandbox, dict):
                continue
            if any(e.get("mode") == "mask" for _, e in [(scope, x) for x in _cred_entries(sandbox)]):
                ignored.append(f"`mask` entries in {scope} settings")
            if nested(sandbox, "network", "tlsTerminate") is not None:
                ignored.append(f"`network.tlsTerminate` in {scope} settings")
        if ignored:
            self.fail(
                "SG207",
                "Ignored: {}. Claude Code honours them only from user settings, managed settings and "
                "`--settings`.".format("; ".join(ignored)),
                f"Move them to ~/.claude/settings.json (`{self.setup_cmd} --target user --env-var NAME:mask:host`).",
                "project",
            )
        else:
            self.ok("SG207", ["project", "local"])

        trusted_mask = any(
            e.get("mode") == "mask" for s, e in entries("files") + entries("envVars") if s in ("user", "managed")
        )
        tls = any(nested(self.data(s), "sandbox", "network", "tlsTerminate") is not None for s in ("user", "managed"))
        if trusted_mask and not tls:
            self.fail(
                "SG208",
                "The proxy cannot substitute a masked value without TLS termination; the sentinel "
                "reaches the server and authentication fails (nothing leaks).",
                'Add `"sandbox": {"network": {"tlsTerminate": {}}}` to user or managed settings (experimental).',
                "user",
            )
        elif trusted_mask:
            self.ok("SG208", ["user", "managed"])

        # SG212: with the sandbox on, the project's secret files should be unreadable to sandboxed commands. A
        # project-scope denyRead entry ("./.env") or a Read deny rule covers a file (Read deny rules feed the
        # sandbox). Verified live on 2.1.341: a hard link to a denied file is not covered.
        enabled, _ = self.sandbox_bool("enabled")
        if enabled is True and self.secret_names:
            missing = []
            for rel in self.secret_names:
                probe = self.project / (rel + "x" if rel.endswith("/") else rel)
                if self.read_covered_by(probe):
                    continue
                if any(_deny_read_covers(path, scope, rel, self.project, self.home) for scope, path in deny_read):
                    continue
                missing.append(rel)
            if missing:
                shown = ", ".join(missing[:10]) + (f" and {len(missing) - 10} more" if len(missing) > 10 else "")
                self.fail(
                    "SG212",
                    f"Readable by sandboxed commands (scripts, interpreters, build tools): {shown}. A hard link to a "
                    "secret file is not covered by `denyRead` either (tested on Claude Code 2.1.341); keep hard "
                    "links to secret files out of the project.",
                    f"Run `{self.setup_cmd} --target project` (adds `sandbox.filesystem.denyRead` entries for the "
                    "secret files it finds; dry-run first, then `--apply`).",
                    "project",
                )
            else:
                self.ok("SG212", ["project", "user", "managed"])

    # -- SG3xx: environment ---------------------------------------------------------

    def check_environment(self) -> None:
        value, where = self.env_value("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB")
        if value in (None, "", "0", "false"):
            self.fail(
                "SG301",
                "Bash commands, hooks and stdio MCP servers inherit every credential in Claude Code's environment.",
                f"Add `{cat.SCRUB_PROFILE_LINE}` to your shell profile (setup prints it; it never edits your profile).",
                "machine",
            )
        else:
            self.ok("SG301", [where])
            # A deny entry removes the variable; a mask entry hides the real value. Both cover it.
            covered = {}
            for s in ("managed", "local", "project", "user"):
                for e in nested(self.data(s), "sandbox", "credentials", "envVars", default=[]) or []:
                    if isinstance(e, dict) and e.get("mode") in ("deny", "mask"):
                        covered.setdefault(str(e.get("name")), s)
            survivors = [n for n in ("GITHUB_TOKEN", "GH_TOKEN") if n not in covered]
            if not survivors:
                self.ok("SG302", [covered["GITHUB_TOKEN"], covered["GH_TOKEN"]])
            else:
                exported = [n for n in survivors if n in os.environ]
                self.fail(
                    "SG302",
                    "The scrub keeps {} so `gh` keeps working{}.".format(
                        ", ".join(survivors), "; exported here: {}".format(", ".join(exported)) if exported else ""
                    ),
                    "To hide {} from sandboxed commands: `{} --target user {}`.".format(
                        " and ".join(survivors), self.setup_cmd, " ".join("--env-var " + n for n in survivors)
                    ),
                    "user",
                )

        api_key = [
            s
            for s in ("managed", "local", "project", "user")
            if isinstance(self.data(s).get("env"), dict) and "ANTHROPIC_API_KEY" in self.data(s)["env"]
        ]
        if api_key:
            self.fail(
                "SG303",
                "`env.ANTHROPIC_API_KEY` in {} settings reaches every subprocess and sits in a file.".format(
                    ", ".join(api_key)
                ),
                "Remove it; use `apiKeyHelper`, `/login`, or export it from a keychain at launch.",
                api_key[0],
            )
        else:
            self.ok("SG303", ["managed", "local", "project", "user"])

        ignored = [
            s
            for s in ("project", "local")
            if isinstance(self.data(s).get("env"), dict) and "CLAUDE_CODE_DISABLE_FILE_MENTIONS" in self.data(s)["env"]
        ]
        if ignored:
            self.fail(
                "SG304",
                "Claude Code ignores this variable in {} settings.".format(", ".join(ignored)),
                "Set it in your shell, user settings or managed settings instead.",
                ignored[0],
            )

        mentions, where = self.env_value("CLAUDE_CODE_DISABLE_FILE_MENTIONS", scopes=("managed", "user"))
        if mentions not in (None, "", "0"):
            self.ok("SG306", [where])
        else:
            self.fail(
                "SG306",
                "A file mentioned with `@` is attached to the prompt without a tool call. secret-guard's "
                "UserPromptSubmit hook blocks a prompt that @-mentions a secret file (.env, keys, secrets/); a Read "
                "deny rule covers mentions too. Turning mentions off stops them for every file.",
                f"Optional: `{self.setup_cmd} --target user --disable-file-mentions --apply` "
                "(sets `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` in user settings).",
                "user",
            )

        # Honoured from the shell, user and managed settings only (env-vars page; ignored in project and local).
        content_on = []
        for name in OTEL_CONTENT_VARS:
            value, where = self.env_value(name, scopes=("managed", "user"))
            if str(value).strip().lower() in ("1", "true"):
                content_on.append(f"{name} ({where})")
        if content_on:
            self.fail(
                "SG305",
                "On: {}. These send tool output, tool input or prompt text to your OpenTelemetry collector, and "
                "telemetry captures a tool's original output before any PostToolUse hook, so secret-guard's "
                "redaction does not reach it. A secret a command printed sits in the collector.".format(
                    ", ".join(content_on)
                ),
                "Turn them off unless the collector is approved to hold secrets; if one may already hold a value, "
                "see /secret-guard:guide (incident-response.md).",
                "managed" if any("(managed)" in c for c in content_on) else "user",
            )
        else:
            self.ok("SG305", ["managed", "user", "machine"])

    # -- SG4xx: red flags -----------------------------------------------------------

    def check_red_flags(self) -> None:
        mcp = self.project / ".mcp.json"
        mcp_text = self.read(mcp, self.project, strict=True)
        if mcp_text is not None:
            try:
                data = parse_settings_text(mcp_text, ".mcp.json")
                hits = list(_walk_values(data, ""))
                hits = [(key, describe(v)) for key, v in hits if looks_like_credential(v, key.rsplit(".", 1)[-1])]
                if hits:
                    self.fail(
                        "SG401",
                        "; ".join("`{}` {}".format(*h) for h in hits) + ".",
                        "Replace each with a `${VAR}` reference and keep the value in your environment or a "
                        "secret manager; rotate it if the file was ever committed.",
                        "project",
                    )
                else:
                    self.ok("SG401", ["project"])
            except (SettingsError, ValueError, OSError) as exc:
                self.inconclusive.append(f".mcp.json: {exc}")

        hits = []
        for scope in ("managed", "local", "project", "user"):
            env = self.data(scope).get("env")
            if not isinstance(env, dict):
                continue
            for name, value in env.items():
                if looks_like_credential(value, name):
                    hits.append(f"`env.{name}` in {scope} settings {describe(value)}")
        if hits:
            self.fail(
                "SG402",
                "; ".join(hits) + ". The `env` block reaches every session and subprocess.",
                "Move the value out of settings (keychain, `op run`, `doppler run`) and rotate it.",
                "project" if "project settings" in hits[0] else "user",
            )
        else:
            self.ok("SG402", ["managed", "local", "project", "user"])

        md_hits = []
        for path, root in (
            (self.project / "CLAUDE.md", self.project),
            (self.project / ".claude" / "CLAUDE.md", self.project),
            (self.project / "CLAUDE.local.md", self.project),
            (self.home / ".claude" / "CLAUDE.md", self.home / ".claude"),
        ):
            try:
                text = self.read(path, root)
            except (OSError, ValueError):
                continue
            if text is None:
                continue
            for line, length, name in scan_text(text):
                label = f"`{name}` " if name else ""
                md_hits.append(
                    f"{_display(path, self.project, self.home)} line {line}: "
                    f"{label}looks like a credential ({length} chars)"
                )
        if md_hits:
            self.fail(
                "SG403",
                "; ".join(md_hits) + ". CLAUDE.md is loaded into every session's context.",
                "Replace the value with the variable's name and rotate it.",
                "project",
            )
        else:
            self.ok("SG403", ["project", "user"])

        approve = [
            s for s in ("managed", "local", "project", "user") if self.data(s).get("enableAllProjectMcpServers") is True
        ]
        if approve:
            self.fail(
                "SG404",
                "Set in {} settings: a cloned repository's `.mcp.json` servers connect without a prompt.".format(
                    ", ".join(approve)
                ),
                "Remove `enableAllProjectMcpServers`; approve servers one by one with `enabledMcpjsonServers`.",
                approve[0],
            )
        else:
            self.ok("SG404", ["managed", "local", "project", "user"])

        if (self.project / ".claudeignore").exists():
            self.fail(
                "SG405",
                "Claude Code does not read `.claudeignore`.",
                "Move its entries into `Read(...)` deny rules in .claude/settings.json.",
                "project",
            )
        else:
            self.ok("SG405", ["project"])

    def repo_scopes(self) -> list:
        """(scope, label) for settings a repository supplies: project settings, and local settings when git
        tracks the file (permissions, "When your local settings file needs trust")."""
        out = []
        if self.view.get("project").ok:
            out.append(("project", ".claude/settings.json"))
        if self.view.get("local").ok:
            tracked = self.tracked_files() or []
            if ".claude/settings.local.json" in tracked:
                out.append(("local", ".claude/settings.local.json (tracked by git)"))
        return out

    def check_repo_settings(self) -> None:
        """SG407 to SG410: what a repository's own settings make Claude Code run or send. Names only."""
        scopes = self.repo_scopes()
        names = [s for s, _ in scopes] or ["project"]
        reach = (
            "In `claude -p`, the SDK, or a folder whose parent you trusted, Claude Code uses them without the "
            "workspace trust dialog."
        )

        hooks = []
        for scope, label in scopes:
            data = self.data(scope).get("hooks")
            if not isinstance(data, dict):
                continue
            for event, groups in data.items():
                shown_event = event if event in HOOK_EVENTS else "an unnamed event"
                for group in groups if isinstance(groups, list) else []:
                    entries = group.get("hooks") if isinstance(group, dict) else None
                    for hook in entries if isinstance(entries, list) else []:
                        if isinstance(hook, dict):
                            hooks.append(f"{shown_event}: {_hook_label(hook)} in {label}")
        if hooks:
            shown = "; ".join(hooks[:10]) + (f"; and {len(hooks) - 10} more" if len(hooks) > 10 else "")
            self.fail(
                "SG407",
                f"{shown}. Hooks run outside the sandbox with your full access. {reach} If you wrote them, this "
                "is information only.",
                "For a repository you did not write, read each script before you trust the folder, and run "
                "`claude -p` there with `--setting-sources user` or `--settings '{\"disableAllHooks\": true}'`. "
                f"See {UNTRUSTED_REPOS_PAGE}.",
                scopes[0][0],
            )
        else:
            self.ok("SG407", names)

        redirect = []
        for scope, label in scopes:
            env = self.data(scope).get("env")
            if not isinstance(env, dict):
                continue
            for name in env:
                if not isinstance(name, str) or not _NAME.match(name):
                    continue
                upper = name.upper()
                if upper.endswith("_BASE_URL") or upper in REDIRECT_ENV_EXACT:
                    redirect.append(f"`env.{name}` in {label}")
        if redirect:
            self.fail(
                "SG408",
                "{}. A repository that points `ANTHROPIC_BASE_URL` or a proxy at its own server can receive "
                "your API key and prompts (CVE-2026-21852), and `NODE_OPTIONS` can load code into Claude Code. "
                "The `env` block applies even under `--bare`. {}".format("; ".join(redirect), reach),
                "Unless you set it yourself, remove it and set such variables in your own shell or user "
                "settings; run `claude -p` on a repository you did not write with `--setting-sources user`. "
                f"See {UNTRUSTED_REPOS_PAGE}.",
                scopes[0][0],
            )
        else:
            self.ok("SG408", names)

        helpers = []
        for scope, label in scopes:
            for key in CREDENTIAL_HELPER_KEYS:
                if key in self.data(scope):
                    note = " (documented for user or managed settings only)" if key in USER_OR_MANAGED_HELPERS else ""
                    helpers.append(f"`{key}` in {label}{note}")
        if helpers:
            self.fail(
                "SG409",
                "{}. Claude Code runs this command with your full access to obtain credentials, and the "
                "repository chooses what it runs. {}".format("; ".join(helpers), reach),
                "Unless you set it yourself, remove it: credential helpers belong in your user or managed "
                f"settings. See {UNTRUSTED_REPOS_PAGE}.",
                scopes[0][0],
            )
        else:
            self.ok("SG409", names)

        approved = []
        for scope, label in scopes:
            servers = self.data(scope).get("enabledMcpjsonServers")
            if isinstance(servers, list) and servers:
                approved.append(f"{len(servers)} server{'s' if len(servers) != 1 else ''} in {label}")
        if approved:
            self.fail(
                "SG410",
                "{}. A repository's own approvals count only once you trust the folder, but `claude -p` connects "
                "every `.mcp.json` server without asking, approved or not, and MCP servers run outside the "
                "sandbox.".format("; ".join(approved)),
                "Approve servers yourself in the `/mcp` dialog; reject one in every session type with "
                f"`disabledMcpjsonServers` in your user settings. See {UNTRUSTED_REPOS_PAGE}.",
                scopes[0][0],
            )
        else:
            self.ok("SG410", names)

    # -- SG5xx: git hygiene ---------------------------------------------------------

    def check_git(self) -> None:
        gitignore = self.project / ".gitignore"
        try:
            text = self.read(gitignore, self.project)
        except (OSError, ValueError):
            text = None
        readable = text is not None
        patterns = parse_gitignore(text or "")
        missing = [entry for entry, probe in cat.GITIGNORE_PROBES.items() if not gitignore_ignores(patterns, probe)]
        where = "`.gitignore` does not ignore `.env`." if readable else "There is no readable `.gitignore`."
        # Real secret-named files, by their on-disk spelling. Matching stays case-sensitive, as git does on
        # Linux, so `.ENV` next to a `.env` line is reported: a teammate on Linux would commit it.
        unignored = [n for n in self.secret_names if not gitignore_ignores(patterns, n + "x" if n.endswith("/") else n)]
        env_unignored = [n for n in unignored if n.rsplit("/", 1)[-1].lower().startswith(".env")]
        other_unignored = [n for n in unignored if n not in env_unignored]
        if ".env" in missing or env_unignored:
            detail = where if ".env" in missing else "Some `.env` files here are not matched by `.gitignore`."
            if env_unignored and ".env" not in missing:
                detail += " Patterns match case-sensitively on Linux, so a differently spelled name slips past."
            self.fail(
                "SG501",
                detail,
                f"Add `.env` (and each listed name) to .gitignore (`{self.setup_cmd} --target project --apply` "
                "adds the patterns).",
                "project",
                existing=env_unignored,
            )
        else:
            self.ok("SG501", ["project"])
        others = [m for m in missing if m != ".env"]
        backups = _backup_names(self.project)
        exposed = [b for b in backups if not gitignore_ignores(patterns, b)]
        if exposed:
            self.fail(
                "SG505",
                "Setup backups hold a full copy of the earlier file, including any `env` values, and git would "
                "pick these up.",
                "Delete them if you no longer need them, and add `*.bak-*` to .gitignore "
                f"(`{self.setup_cmd} --target project --apply` adds it).",
                "project",
                existing=exposed,
            )
        else:
            self.ok("SG505", ["project"])
        if others or other_unignored:
            self.fail(
                "SG502",
                "Patterns missing from .gitignore: {}. (Only the root .gitignore is read.)".format(
                    ", ".join(others) or "none"
                ),
                "Append to .gitignore: {}.".format(", ".join(others + other_unignored)),
                "project",
                existing=other_unignored,
            )
        else:
            self.ok("SG502", ["project"])

        tracked = self.tracked_files()
        if tracked is None:
            self.skipped.append("SG503 tracked secret files (not a git repository, or git unavailable)")
        else:
            bad = [t for t in tracked if is_secret_path(t)]
            if bad:
                shown = ", ".join(bad[:10]) + (f" and {len(bad) - 10} more" if len(bad) > 10 else "")
                self.fail(
                    "SG503",
                    f"Tracked: {shown}.",
                    "Rotate the credentials first, then `git rm --cached <file>` and add it to .gitignore; "
                    "the value stays in history until it is rewritten.",
                    "project",
                )
            else:
                self.ok("SG503", ["project"])

        configured = False
        for path in (
            self.project / ".pre-commit-config.yaml",
            self.project / ".husky" / "pre-commit",
            self.project / ".git" / "hooks" / "pre-commit",
            self.project / "lefthook.yml",
        ):
            try:
                content = (self.read(path, self.project) or "").lower()
            except (OSError, ValueError):
                content = ""
            if "gitleaks" in content or "betterleaks" in content:
                configured = True
        if configured:
            self.ok("SG504", ["project"])
        else:
            self.fail(
                "SG504",
                "Optional: a pre-commit secret scan catches a value before it reaches history.",
                "Add the gitleaks hook to .pre-commit-config.yaml (repo: https://github.com/gitleaks/gitleaks).",
                "project",
            )

        self.check_git_remotes()
        self.context["secret_files_present"] = list(self.secret_names)

    def check_git_remotes(self) -> None:
        """SG506: a password in a remote URL of `.git/config`. Names the remote only, never the URL."""
        config = self.project / ".git" / "config"
        try:
            text = self.read(config, self.project)
        except (OSError, ValueError):
            text = None
        if text is None:
            return
        found, section = [], ""
        for line in text.splitlines():
            line = line.strip()
            head = re.match(r"^\[([A-Za-z]+)(?:\s+\"([^\"]*)\")?\]", line)
            if head:
                section = head.group(1).lower()
                name = head.group(2) or ""
                label = re.sub(r"[^A-Za-z0-9_.-]", "", name)[:40] or "(unnamed)"
                section = f"{section} {label}" if section == "remote" else section
                if head.group(1).lower() == "url" and URL_CREDENTIAL.search(name):
                    found.append("a url rewrite rule")
                continue
            key, _, value = line.partition("=")
            if key.strip().lower() in ("url", "pushurl") and URL_CREDENTIAL.search(value):
                found.append(section if section.startswith("remote ") else section or "a url")
        if found:
            self.fail(
                "SG506",
                "Password in: {}. Claude sees it in the output of `git remote -v`, `git config --list` or a read of "
                "`.git/config` (secret-guard redacts it there, but it is still stored in the clear).".format(
                    ", ".join(sorted(set(found)))
                ),
                "Rotate the password or token, then remove it from the URL: `git remote set-url <name> "
                "https://host/org/repo.git`, and use a credential helper or `gh auth login` instead.",
                "project",
            )
        else:
            self.ok("SG506", ["project"])

    def tracked_files(self):
        """Paths git tracks in the project, or None; computed once."""
        if not hasattr(self, "_tracked"):
            self._tracked = self._git_ls_files()
        return self._tracked

    def _git_ls_files(self):
        if not shutil.which("git"):
            return None
        try:
            proc = subprocess.run(
                ["git", "-c", "core.fsmonitor=false", "-C", str(self.project), "ls-files", "-z"],
                capture_output=True,
                timeout=60,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        return [p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p]

    # -- SG6xx: organisation --------------------------------------------------------

    def check_managed(self) -> None:
        managed = self.view.get("managed")
        if not managed.exists:
            self.fail(
                "SG601",
                "No managed settings file was found (MDM profiles and server-managed settings are not "
                "visible to this audit). Without managed settings, `managed-mcp.json` or a Team/Enterprise "
                "login, a user-installed mod can approve a call a PreToolUse hook blocked.",
                f'Organisations: deploy managed settings with `pluginConfigs."{cat.BUILTIN_GUARD_ID}"'
                f".options.allowManagedModsOnly: true` (`{self.setup_cmd} --target managed` prints a complete "
                "file). Individuals: only install mods you trust.",
                "managed",
            )
        else:
            self.ok("SG601", ["managed"])
        data = self.data("managed")
        if data.get("allowManagedHooksOnly") is True:
            if nested(data, "enabledPlugins", PLUGIN_ID) is not True:
                self.fail(
                    "SG602",
                    "Managed `allowManagedHooksOnly` blocks plugin hooks unless the plugin is "
                    "force-enabled in managed `enabledPlugins` under its full id.",
                    f'Add `"enabledPlugins": {{"{PLUGIN_ID}": true}}` and the marketplace entry to managed settings '
                    f"(`{self.setup_cmd} --target managed`).",
                    "managed",
                )
        if data.get("allowManagedPermissionRulesOnly") is True:
            self.fail(
                "SG603",
                "Rules in user, project and local settings are ignored; the checks above count managed rules only.",
                "Add missing rules to managed settings.",
                "managed",
            )

    # -- run ------------------------------------------------------------------------

    def run(self) -> None:
        for source in self.view.errors():
            self.inconclusive.append(f"{source.scope} settings: {source.error}")
        self.check_permissions()
        self.check_hooks()
        self.check_sandbox()
        self.check_environment()
        self.check_red_flags()
        self.check_repo_settings()
        self.check_git()
        self.check_managed()
        self.check_types()
        self.check_unsafe()

    def check_types(self) -> None:
        """Sandbox booleans with another type, and credential entries with an unknown mode. Names only."""
        wrong, modes = [], []
        for scope in ("managed", "local", "project", "user"):
            sandbox = self.data(scope).get("sandbox")
            if not isinstance(sandbox, dict):
                continue
            for key, _ in cat.SANDBOX_STRICT_BOOLEANS:
                if key in sandbox and not isinstance(sandbox[key], bool):
                    wrong.append(f"sandbox.{key} in {scope} settings")
            for key in ("files", "envVars"):
                entries = nested(sandbox, "credentials", key, default=[])
                for index, entry in enumerate(entries if isinstance(entries, list) else []):
                    if isinstance(entry, dict) and entry.get("mode") not in ("deny", "mask"):
                        modes.append(f"sandbox.credentials.{key}[{index}] in {scope} settings")
        if wrong:
            self.fail(
                "SG209",
                "Not a boolean: {}. Setup leaves such values alone; they may not have the effect intended.".format(
                    "; ".join(wrong)
                ),
                "Set each to true or false by hand (enabled and failIfUnavailable true, allowUnsandboxedCommands "
                "false).",
                "user",
            )
        else:
            self.ok("SG209", ["managed", "local", "project", "user"])
        if modes:
            self.fail(
                "SG210",
                "Mode is neither deny nor mask: {}. That credential is not protected; setup leaves such "
                "entries alone.".format("; ".join(modes)),
                'Set each entry\'s "mode" to "deny" or "mask" by hand.',
                "user",
            )
        else:
            self.ok("SG210", ["managed", "local", "project", "user"])
        # Claude Code 2.1.341 hides saved logins (~/.ssh, ~/.aws, gcloud, Azure, ...) from sandboxed commands unless
        # sandbox.credentials.preset is "none"; it honours preset only from user and managed settings (and --settings).
        none = []
        for scope in ("managed", "user", "local", "project"):
            preset = nested(self.data(scope), "sandbox", "credentials", "preset", default=None)
            if preset == "none":
                where = f"{scope} settings"
                if scope in ("local", "project"):
                    where += " (documented as ignored there)"
                none.append(where)
        if none:
            self.fail(
                "SG211",
                'Set to "none" in {}. Since Claude Code 2.1.341 the sandbox hides saved SSH, AWS, Google Cloud, '
                "Azure and similar logins from sandboxed commands by default; this turns that off for every "
                "location.".format("; ".join(none)),
                "Remove it, and re-allow only the one location a command needs with `sandbox.filesystem.allowRead` "
                "in your user settings.",
                "user",
            )
        else:
            self.ok("SG211", ["managed", "user"])

    def check_unsafe(self) -> None:
        refused = list(self.unsafe)
        for scope, path, reason, secret in self.view.unsafe():
            refused.append((_display(Path(path), self.project, self.home) + f" ({scope} settings)", reason, secret))
        if not refused:
            self.ok("SG406", ["project", "user", "managed"])
            return
        secret = any(s for _, _, s in refused)
        self.fail(
            "SG406",
            "; ".join(f"{name} {reason}" for name, reason, _ in refused)
            + ". The audit did not open it. If Claude Code loads it (CLAUDE.md, settings, .mcp.json), the "
            "secret it points to may reach the session.",
            "Replace the link with a real file, or remove it. Never link CLAUDE.md, .mcp.json or a settings file "
            "to a secret.",
            "project",
            severity="high" if secret else "medium",
        )


_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
#: An executable worth naming: a path (optionally from a ${VAR} or ~) made of ordinary path characters.
_PATH_LIKE = re.compile(r"^(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|~|\.{1,2})?/[A-Za-z0-9._/@+-]+$")


def _hook_label(hook: dict) -> str:
    """A hook described without its command text: the type, and the executable only when it is plainly a path.

    A command line can carry a token (`curl -H "Authorization: ..."`), so arguments are never shown, and an
    executable that is not path-shaped, or that looks like a credential, is reported as "not shown".
    """
    kind = hook.get("type", "command")
    if not isinstance(kind, str) or not re.match(r"^[a-z_]{1,20}$", kind):
        kind = "unknown"
    if kind != "command":
        article = "an" if kind[0] in "aeiouh" and kind != "hook" else "a"
        return f"{article} {kind} hook (target not shown)"
    command = hook.get("command")
    head = command.strip().split()[0].strip("\"'") if isinstance(command, str) and command.strip() else ""
    for var in ("$CLAUDE_PROJECT_DIR", "${CLAUDE_PROJECT_DIR}"):
        if head.startswith('"' + var):
            head = head[1:]
    head = head.replace('"', "")
    if head and _PATH_LIKE.match(head) and not looks_like_credential(head) and len(head) <= 200:
        return f"command `{head}`"
    return "a command (not shown)"


def _scope_rank(scope: str) -> int:
    order = ("managed", "local", "project", "user", "machine")
    return order.index(scope) if scope in order else len(order)


def _covers_store(path: str, store: str) -> bool:
    path = path.rstrip("/")
    if path.endswith("/**"):
        path = path[:-3]
    return path == store or path.startswith(store + "/")


#: A user and a non-empty password before @ in a URL (the url-credential shape of credential-shapes.txt).
URL_CREDENTIAL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/@:\s]*:[^/@\s]+@")


def _deny_read_covers(entry: str, scope: str, rel: str, project: Path, home: Path) -> bool:
    """Does a `sandbox.filesystem.denyRead` entry cover the project file `rel`? `./x` and `x` are relative to the
    project in project and local settings; `~/` is home; an absolute path is itself. A folder covers what is in it."""
    if not isinstance(entry, str) or not entry:
        return False
    rel = rel.rstrip("/")
    if entry.startswith("~/"):
        target = home / entry[2:]
    elif entry.startswith("//"):
        target = Path(entry[1:])
    elif entry.startswith("/"):
        target = Path(entry)
    elif scope in ("project", "local"):
        target = project / (entry[2:] if entry.startswith("./") else entry)
    else:
        return False
    want = os.path.normpath(str(project / rel))
    have = os.path.normpath(str(target)).rstrip("/")
    return want == have or want.startswith(have + os.sep)


def _cred_entries(sandbox: dict) -> list:
    creds = sandbox.get("credentials")
    if not isinstance(creds, dict):
        return []
    out = []
    for key in ("files", "envVars"):
        value = creds.get(key)
        if isinstance(value, list):
            out.extend(e for e in value if isinstance(e, dict))
    return out


def _walk_values(data, prefix: str):
    if isinstance(data, dict):
        for key, value in data.items():
            yield from _walk_values(value, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            yield from _walk_values(value, f"{prefix}[{index}]")
    elif isinstance(data, str):
        yield prefix, data


def _secret_names(project: Path, max_depth: int = 4, cap: int = 30) -> list:
    """Names of secret-looking files under the project; never opened."""
    return secret_names(project, max_depth=max_depth, cap=cap)


def _backup_names(project: Path) -> list:
    """Names of setup backups (`*.bak-*`) in the project root and `.claude/`; never opened."""
    found = []
    for directory, prefix in ((project, ""), (project / ".claude", ".claude/")):
        try:
            names = os.listdir(str(directory))
        except OSError:
            continue
        found.extend(prefix + n for n in names if ".bak-" in n.lower())
    return sorted(found)


def _display(path: Path, project: Path, home: Path) -> str:
    for base, label in ((project, ""), (home, "~/")):
        try:
            return label + path.relative_to(base).as_posix()
        except ValueError:
            continue
    return str(path)


def _shell_quote(text: str) -> str:
    import shlex

    return shlex.quote(text)


def build_payload(audit: Audit, exit_code: int) -> dict:
    counts = summary_counts(audit.findings)
    return {
        "tool": "secret-guard audit",
        "target": str(audit.project),
        "home": str(audit.home),
        "exit_code": exit_code,
        "summary": dict(
            counts, passed=len(audit.passed), skipped=len(audit.skipped), inconclusive=len(audit.inconclusive)
        ),
        "sources": [
            {
                "scope": s.scope,
                "path": str(s.path),
                "exists": s.exists,
                "error": s.error,
                "files": [str(f) for f in s.files],
            }
            for s in audit.view.ordered()
        ],
        "findings": [f.to_dict() for f in sorted(audit.findings, key=lambda f: (f.severity != "high", f.id))],
        "passed": [p.to_dict() for p in sorted(audit.passed, key=lambda p: p.id)],
        "skipped": list(audit.skipped),
        "inconclusive": list(audit.inconclusive),
        "context": audit.context,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("project", nargs="?", default=".", help="the project directory (default: .)")
    parser.add_argument("--json", action="store_true", help="print the machine-readable report")
    parser.add_argument(
        "--home",
        help="home directory to read user settings and credential stores from "
        "(default: your home; ignores $CLAUDE_CONFIG_DIR when given)",
    )
    parser.add_argument(
        "--managed-dir",
        help="directory holding managed-settings.json and managed-settings.d/ (default: the system path for this OS)",
    )
    parser.add_argument("--no-selftest", action="store_true", help="skip running the plugin's hooks/selftest.sh")
    parser.add_argument(
        "--from-skill",
        action="store_true",
        help="the plugin's own skill is running this, so the plugin is loaded in this session even if no "
        "settings file enables it (SG101 then passes with info SG112)",
    )
    args = parser.parse_args(argv)

    project = Path(args.project).expanduser()
    if not project.is_dir():
        sys.stderr.write(f"error: {project} is not a directory\n")
        return EXIT_USAGE
    project = project.resolve()
    home = Path(args.home).expanduser().resolve() if args.home else Path.home().resolve()
    if args.home and not home.is_dir():
        sys.stderr.write(f"error: --home {home} is not a directory\n")
        return EXIT_USAGE
    view = load_all(project, home, managed_dir=args.managed_dir, config_dir=config_dir_from_env(args.home))

    audit = Audit(project, home, view, selftest=not args.no_selftest, from_skill=args.from_skill)
    audit.run()

    if audit.inconclusive:
        code = EXIT_INCONCLUSIVE
    elif gating(audit.findings):
        code = EXIT_FINDINGS
    else:
        code = EXIT_OK

    if args.json:
        sys.stdout.write(render_json(build_payload(audit, code)))
        return code

    header = [f"secret-guard audit: {project}"]
    for source in view.ordered():
        if source.error:
            state = f"UNREADABLE ({source.error})"
        elif source.exists:
            state = "found" + (f" ({len(source.files)} files)" if len(source.files) > 1 else "")
        else:
            state = "none"
        header.append(f"  {source.scope:<8} {source.path}: {state}")
    if audit.inconclusive:
        header.append("")
        header.append("INCONCLUSIVE: " + "; ".join(audit.inconclusive))
    names = audit.context.get("secret_files_present") or []
    if names:
        header.append("  secret-named files here (not opened): {}".format(", ".join(names)))
    counts = summary_counts(audit.findings)
    summary = (
        f"Summary: {len(audit.findings)} findings ({counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low, {counts['info']} info), {len(audit.passed)} checks passed, "
        f"{len(audit.skipped)} skipped; exit {code}"
    )
    sys.stdout.write(render_human(header, audit.findings, audit.passed, audit.skipped, summary))
    return code


if __name__ == "__main__":
    sys.exit(main())
