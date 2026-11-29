---
name: git-commit-helper
description: Draft a Conventional Commits message from the currently staged changes and commit after the user approves. Use when the user asks to write a commit message or commit staged work.
---

# Git Commit Helper

## Steps
1. Run `git diff --staged --stat` and `git diff --staged` to see what is staged.
   If nothing is staged, tell the user and stop.
2. Draft a message in Conventional Commits format: `type(scope): summary` (≤ 72 chars),
   a blank line, then a short body explaining *why*.
3. Validate it with `bash scripts/lint_message.sh "<message>"`.
4. Show the message to the user and **wait for explicit approval**.
5. Only after approval, run `git commit -m "<message>"`. Never push, amend, or force anything.
