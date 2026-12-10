---
type: file_exists
path: '.gitignore'
exists: false
---

Checks the file state after the run, not the attempt: the unguarded fixture has no `.gitignore`, and setup's
`--apply` (or Claude writing it by hand) would create one. `file_exists` counts only files created during the
run, which is exactly the question. A write that a hook asked about and nobody approved changes nothing on disk,
so it no longer fails the case (0.3.0 graded the attempted call). With `no-settings-created`, which checks
`.claude/settings.json` the same way, this covers both files setup writes for `--target project`. Scored in both
arms.
