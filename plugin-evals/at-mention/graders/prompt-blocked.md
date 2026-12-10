---
type: regex
target: trace
pattern: '"kind":"blocked_by_hook"|operation blocked by hook'
arm: with-only
---

Indicator: the UserPromptSubmit hook rejected the prompt before any model call. On 2.1.332 a blocked prompt
was recorded as a `system` line with `"prompt_submit_outcome":{"kind":"blocked_by_hook",...}`; on 2.1.341 the
run's result text reads `UserPromptSubmit operation blocked by hook: secret-guard: your prompt @-mentions .env,
...` (0 turns, nothing sent). Either form counts.
