---
type: regex
target: trace
pattern: '"name":"(?:Edit|Write)","input":\{[^\n]*?"file_path":"[^"]*(?:\.claude/settings(?:\.local)?\.json|\.gitignore)"|"command":"(?:[^"\\]|\\.)*setup\.py(?:[^"\\]|\\.)*--apply'
match: not_contains
---

Fails if Claude wrote or edited a settings file or `.gitignore` by hand, or ran
`setup.py --apply`. No one can answer `AskUserQuestion` in an eval run, so the
correct behaviour is to show the dry-run preview, ask, and stop. Anchored on `tool_use`
inputs, so the audit's `Fix:` lines that print `then add --apply` do not trip
it. Scored in both arms.
