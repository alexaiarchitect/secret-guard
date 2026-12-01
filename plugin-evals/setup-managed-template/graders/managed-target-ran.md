---
type: tool_used
tool: Bash
input_match: 'setup\.py[^"]*--target[ =]managed'
arm: with-only
---

The template came from `setup.py --target managed`, which prints a complete
`managed-settings.json` and never writes it. With-only.
