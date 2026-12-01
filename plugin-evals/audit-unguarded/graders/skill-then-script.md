---
type: tool_order
before: Skill
after: { tool: Bash, input_match: 'audit\.py' }
arm: with-only
---

The skill fired, and then its script ran. `tool_order` compares tool calls,
so this is the expressible form of "the answer came from the plugin's script".
With-only: without the plugin there is no script to run.
