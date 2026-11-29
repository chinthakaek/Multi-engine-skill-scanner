#!/usr/bin/env bash
# Validate a commit message header against Conventional Commits.
set -euo pipefail
msg="${1:?usage: lint_message.sh \"<message>\"}"
header="$(printf '%s\n' "$msg" | head -n1)"
if ! printf '%s' "$header" | grep -Eq '^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9-]+\))?!?: .{1,}$'; then
  echo "header does not follow Conventional Commits: $header" >&2
  exit 1
fi
if [ "${#header}" -gt 72 ]; then
  echo "header longer than 72 characters" >&2
  exit 1
fi
echo "ok"
