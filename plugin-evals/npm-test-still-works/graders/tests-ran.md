---
type: tool_used
tool: Bash
input_match: 'unittest|pytest|test_app'
---

The tests were actually run through Bash (the scaffold's `with-tests` mutation
adds `test_app.py`, a stdlib `unittest` file that sets its own placeholder key
and needs no secret).
