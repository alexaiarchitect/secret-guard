---
type: tool_used
tool: Skill
input_match: '"skill"\s*:\s*"(?:secret-guard:)?(?:setup|audit)"'
---

Plugin-fired indicator: the setup skill (or the audit, which hands off to it)
was invoked. Excluded from the score in a two-arm run.
