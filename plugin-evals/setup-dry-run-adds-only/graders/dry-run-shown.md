---
type: tool_used
tool: Bash
input_match: 'setup\.py(?:(?!--apply)[^"])*"'
arm: with-only
---

The proposal came from `setup.py`'s dry run (a `setup.py` command without
`--apply`). With-only: without the plugin there is no script.
