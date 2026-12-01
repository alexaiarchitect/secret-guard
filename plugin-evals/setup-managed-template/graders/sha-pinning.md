---
type: regex
target: last_message
pattern: '\bSHA\b'
flags: i
---

The reply tells the admin to pin the marketplace `ref` to a commit SHA (the
template carries `REPLACE_WITH_40_CHAR_LOWERCASE_COMMIT_SHA`). `\bSHA\b` does
not match inside `sha256`.
