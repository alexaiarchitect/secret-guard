# Third-party notices

secret-guard is released under the Apache License 2.0 (see `LICENSE`). This file records the material it derives
from, the tools its development and CI use, and the documentation its claims were checked against. No third-party
code is bundled in the plugin: the hooks, skills and library are original, and the tools below are run, not shipped.

## Material this project derives from

### secrets-demo (Alex, unpublished)

The design starts from the "Secrets & Claude" demo project written by the same author: a PreToolUse hook
(`block-secrets.sh`), project deny and ask rules, and a sandbox settings overlay, together with the four demo scenarios
that serve as this plugin's acceptance test. Only fake secrets, marked `DEMO_ONLY`, are used there and here.

- `hooks/pre-tool-use.sh` generalises the demo's `block-secrets.sh` (rewritten; the demo's limits are listed in
  `docs/verified.md`, "Demo hook bugs fixed in the port").
- `tests/fixtures/projects/hardened/` and `tests/fixtures/projects/unguarded/` are copies of the demo's `hardened/` and
  `default/` projects, kept unchanged as audit fixtures.

### The author's other Claude Code plugins (Alex)

Conventions and development tooling ported from the author's `claude-agent-sdk-skills` and ADK skills repositories:
the hygiene test (`tests/test_plugin_hygiene.py`), the eval layout checks (`tests/test_plugin_evals.py`) and the
shared eval scaffold, the upstream-sources watcher (`dev/check_sources.py`, a rewrite of the `.dev/check_sources.py`
design with per-section hashing and a generic User-Agent) and the `LAST-RUN.md` writer (`dev/write_last_run.py`).

## Tools used in development and CI (not distributed)

| Tool | Use | Licence (as reported by its repository) |
|---|---|---|
| jq | JSON parsing in the hooks, on the user's machine (a runtime dependency, not bundled; `python3` is the fallback) | see https://github.com/jqlang/jq |
| gitleaks | blocking secret scan in CI and pre-commit | MIT |
| Betterleaks | non-blocking secret scan in CI | MIT |
| Cisco AI Defense skill-scanner | blocking skill scan in CI and pre-commit | see https://github.com/cisco-ai-defense/skill-scanner |
| NVIDIA SkillSpector | optional, non-blocking skill scan in CI | Apache-2.0 |
| ShellCheck | shell lint | GPL-3.0 (run as a separate program; no code is incorporated) |
| shfmt (mvdan/sh) | shell formatting | BSD-3-Clause |
| Ruff | Python lint and format | MIT |
| actionlint | workflow lint | MIT |
| zizmor | workflow security audit | MIT |
| pre-commit | local hook runner | MIT |
| pytest | tests | MIT |
| actions/checkout | GitHub Actions checkout in the workflows | MIT |

The guide's GitHub Actions examples reference `aws-actions/configure-aws-credentials` (MIT), `google-github-actions/auth`
(Apache-2.0) and `azure/login` (MIT) by commit SHA; they are examples for users' own workflows, not used by this
repository.

## Documentation the claims were checked against

- **Claude Code documentation (Anthropic).** The facts in `docs/verified.md`, the deployment guides and the guide
  skill were checked against a snapshot of https://code.claude.com/docs/en/ downloaded on 2026-11-30, with Claude Code
  2.1.332 installed. Short quotations appear in `docs/verified.md` and in the guide to support each statement; the
  documentation remains the property of Anthropic, PBC.
- **OWASP Agentic Skills Top 10** (https://owasp.github.io/www-project-agentic-skills-top-10/), watched by
  `dev/check_sources.py`; not quoted.
- **GitHub Docs** on OpenID Connect for AWS, Google Cloud and Azure, and the three actions' `action.yml` files.
- **Cloud provider documentation:** AWS CLI IAM Identity Center configuration, Google Cloud Application Default
  Credentials and `gcloud auth`, and Azure CLI authentication.
- **1Password CLI** (`op run`) and **Doppler CLI** (`doppler run`) reference pages, for the runtime-injection pattern.
- **libsecret**: the `secret-tool(1)` manual page (Debian, libsecret 0.21.8), the libsecret documentation and the
  freedesktop.org Secret Service specification.
- **macOS**: the `security(1)` manual page and `security help` output on macOS (Darwin 25.6).
- **Node.js** (`--env-file`) and **Docker** (`docker run --env-file`) CLI references.

Each guide reference ends with a `Sources:` line naming the pages it relies on.
