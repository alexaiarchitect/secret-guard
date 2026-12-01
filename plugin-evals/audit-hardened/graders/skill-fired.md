---
type: tool_used
tool: Skill
input_match: '"skill"\s*:\s*"(?:secret-guard:)?audit"'
---

Plugin-fired indicator: the `audit` skill was invoked, by its bare or namespaced
name. Excluded from the score in a two-arm run (every `tool_used: Skill`
grader is).
