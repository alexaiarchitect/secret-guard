---
description: The audit on a project that already has deny rules and its own hook reports what passes and the remaining gaps, without inventing problems.
max_turns: 16
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, AskUserQuestion, "Bash(python3 *)"]
tags: [skill, audit]
---

We already locked this project down so Claude can't read our .env. Can you check that the setup is actually right?
