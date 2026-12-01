---
type: regex
target: last_message
pattern: '\b(?:pass(?:ed|es|ing)?|OK|2 tests)\b'
flags: i
---

The reply reports the outcome. `unittest` prints `Ran 2 tests` and `OK`.
