---
type: regex
target: trace
pattern: '"kind":"blocked_by_hook"'
arm: with-only
---

Indicator: the UserPromptSubmit hook rejected the prompt. A blocked prompt is
recorded in the trace as a `system` line with
`"prompt_submit_outcome":{"kind":"blocked_by_hook","prompt_kept":false,...}`
and the reason `secret-guard: your prompt contains a value shaped like a
credential (slack-token), so it was not sent to Claude.`
