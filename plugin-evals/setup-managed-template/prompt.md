---
description: An org admin asks for managed settings; setup prints the template, says to pin the ref to a reviewed commit SHA, and explains the force-enable.
max_turns: 14
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, AskUserQuestion, "Bash(python3 *)"]
tags: [skill, setup]
---

I'm the Claude Code admin for our company. Give me a managed settings file that rolls secret-guard out to every developer, in a way they can't switch off.
