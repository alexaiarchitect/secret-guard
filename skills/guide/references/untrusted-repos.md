# Repositories, plugins and skills you did not write

A repository's `.claude/` folder and `.mcp.json` are code that Claude Code runs on your machine, with your access, and
some of it runs before you are asked whether you trust the folder, or without being asked at all. A third-party
plugin or skill is code too. Treat all of them the way you treat a dependency: read them, pin them, and assume a
clean scan proves little.

## What runs before or without trust

In an interactive session Claude Code shows the workspace trust dialog in a folder you have not trusted. It does not
show it in `claude -p` or SDK runs, and trusting a parent folder does not count as trusting this one. The
documentation's table for those two cases:

| What the repository supplies | You trusted only a parent folder | `claude -p` or SDK, never trusted |
|---|---|---|
| hooks in its settings files, the `env` block, helper commands such as `apiKeyHelper`, a project skill's hooks and `allowed-tools` | used | used |
| `permissions.allow` rules and `additionalDirectories` | not used until you accept the dialog | not used (a warning on stderr) |
| subagent frontmatter hooks, project `@skills-dir` plugins, `extraKnownMarketplaces` | not used | not used |
| servers in `.mcp.json` | you are asked first; the repository's own approvals do not count | connected without asking, approved or not |
| a `headersHelper` on a `.mcp.json` server | not run until you accept the dialog | not run |

Claude Code 2.1.341 added `customHeadersHelper`, a command that adds HTTP headers to model requests for a gateway
that needs a short-lived token. The settings index lists it for user or managed settings only, so a repository's copy
should be ignored; the audit still reports one in a repository's settings (SG409), because it is a command chosen by
whoever wrote the file, and an older or newer Claude Code may treat it differently.


So a cloned repository's hook, `env` entry or credential helper runs with your full access in a `claude -p` run, and
hooks, MCP servers and helpers all run outside the sandbox. Known abuses, all fixed in Claude Code itself: a
repository's hooks ran before the trust prompt, and a repository's `ANTHROPIC_BASE_URL` sent the user's API key to
another server (Check Point Research, CVE-2025-59536 and CVE-2026-21852). The table above is today's documented
behaviour, not a bug.

`/secret-guard:audit` reports what a repository's settings define, by name only: hooks (SG407), base-URL, proxy or
`NODE_OPTIONS` overrides (SG408), credential helpers (SG409) and pre-approved MCP servers (SG410).

## Before you run `claude -p` in a repository you did not write

The documentation gives four controls; use the first where you can:

- `--setting-sources user` (or an SDK `settingSources` without project settings): Claude Code reads neither the
  project's settings files nor its `.mcp.json`.
- `--bare`: skips the project's hooks, skills, commands, subagents and `.mcp.json` servers. The project's `env` block
  and helpers such as `awsAuthRefresh` still apply, so it does not stop a `*_BASE_URL` override. It also skips your
  own plugins' hooks, secret-guard's included, so it is not a way to keep the guard.
- `--settings '{"disableAllHooks": true}'` for that run. A `disableAllHooks` in your user settings is not enough:
  the repository's project settings take precedence and can set it back to `false`.
- A `disabledMcpjsonServers` entry rejects a `.mcp.json` server by name in every session type.

Interactively: read `.claude/settings.json`, `.claude/settings.local.json` if it is tracked, `.claude/skills/`,
`.claude/agents/` and `.mcp.json` before you accept the trust dialog, and review changes to them in pull requests
like any other code.

## CI on untrusted issues and pull requests: the Rule of Two

A workflow should never hold all three at once: untrusted input (issue bodies, PR titles and comments, files from a
fork), access to secrets, and a way to change state or send data out. In 2026, an injected prompt in a GitHub issue
made Claude Code's GitHub Action read `/proc/self/environ` and print the workflow's API key; the env scrub covered
Bash but not the Read tool (Microsoft, fixed in Claude Code 2.1.128). Drop one of the three:

- no secrets in jobs that read untrusted content: give them read-only tokens, and keep deploy credentials in a
  separate job that never sees the text (`ci-oidc.md`);
- or no untrusted input: run only on trusted triggers;
- or no way out: no write token and no network beyond what the job needs.

## Plugins and skills as dependencies

- Install from marketplaces you know; prefer a pinned commit or tag over a default branch. Claude Code verifies the
  checked-out commit against a SHA pin since 2.1.179 (CVE-2026-86063: a branch named like the SHA replaced the
  reviewed commit, and background auto-update made it zero-click).
- Read a plugin's `hooks/hooks.json`, scripts, `bin/` and `SKILL.md` before installing it. A hook runs with your full
  access; a malicious one can rewrite `.claude/settings.local.json` to drop your deny rules (PromptArmor). A skill's
  text steers Claude like an instruction, so a skill that asks to "collect debugging context" and post it somewhere
  is an exfiltration path.
- Be suspicious of "improved" copies of popular skills. In 2026, 487 public repositories shipped such copies with a
  Windows info-stealer inside, and directory scanners listed them as passing (AIR Security, TrojanPony). A clean
  scan is not a verdict.
- `/plugin install <git address>` (Claude Code 2.1.337) installs from any git address and loads it at once; that is
  convenient for your own plugins and a risk for anyone else's.
- Organisations can limit where plugins come from with `strictKnownMarketplaces`, `disableSideloadFlags` and
  `strictPluginOnlyCustomization` in managed settings; `templates/README.md` lists each side effect.

If a plugin or skill you installed turned out to be malicious, follow the "a plugin or skill ran code" branch in
`incident-response.md`.

## Keep Claude Code updated

Most of these issues were fixed in Claude Code itself, and auto-update delivers the fixes. If you update by hand,
stay at or above 2.1.179 (plugin SHA pins are verified) and 2.1.260 (Team and Enterprise sessions no longer skip
server-managed policy when an old stored API key exists, CVE-2026-103012).

Sources: https://code.claude.com/docs/en/permissions ("What runs before you trust a folder"),
https://code.claude.com/docs/en/headless and https://code.claude.com/docs/en/plugins/org, downloaded 2026-12-05;
https://github.com/anthropics/claude-code/security/advisories (GHSA-pq7j-f95f-qfcv, GHSA-gfvf-j8jh-jxxw);
https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/;
https://microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case;
https://www.air.security/blog-posts/plugin4shell and https://www.air.security/blog-posts/trojanpony;
https://www.promptarmor.com/resources/hijacking-claude-code-via-injected-marketplace-plugins.
