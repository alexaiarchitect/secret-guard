"""Shared, standard-library-only code for secret-guard's audit and setup scripts.

The modules here never read a secret's value. They read settings files, file
*names* and variable *names*; where a value has to be judged (a settings `env`
entry, an `.mcp.json` field, a line of `CLAUDE.md`), it is classified by shape in
memory and reported only as "looks like a credential (N chars)".

- `catalogue`: the single source of truth for recommended rules and templates.
- `settings_io`: locate and load user, project, local and managed settings.
- `rules`: how permission rules match paths and commands, for the audit.
- `shapes`: credential-shape classification and secret-path recognition.
- `merge`: the add-only merge, the unified diff and the backup writer.
- `findings`: the `Finding` record and its JSON and human renderers.
"""

from __future__ import annotations

PLUGIN_NAME = "secret-guard"
MARKETPLACE_NAME = "alexaiarchitect-secret-guard"
PLUGIN_ID = PLUGIN_NAME + "@" + MARKETPLACE_NAME
GITHUB_REPO = "alexaiarchitect/secret-guard"

#: Exit codes shared by every script, matching the sibling plugins' convention.
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INCONCLUSIVE = 3
