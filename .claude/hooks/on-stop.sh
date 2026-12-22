#!/bin/bash
# .claude/hooks/on-stop.sh
# Stop hook: runs scripts/check.sh once per set of changes, in cloud sessions only.
# If the same files already passed, by hand or here, it does not run them again.
# Exit 0 = let Claude stop. Exit 2 = send Claude back with stderr.

[ "$CLAUDE_CODE_REMOTE" = "true" ] || exit 0
cd "$CLAUDE_PROJECT_DIR" || exit 2

TMP="${CHECK_STATE_DIR:-/tmp}"
TRIES="$TMP/portfolio-check.tries"
LOG="$TMP/portfolio-check.log"

if bash scripts/check.sh --already-passed; then
  rm -f "$TRIES"
  exit 0
fi

if bash scripts/check.sh > "$LOG" 2>&1 < /dev/null; then
  rm -f "$TRIES"
  exit 0
fi

# Two fix rounds, then let Claude stop and report what still fails
echo try >> "$TRIES"
if [ "$(wc -l < "$TRIES")" -gt 2 ]; then
  rm -f "$TRIES"
  echo '{"systemMessage": "scripts/check.sh still fails after two fix rounds"}'
  exit 0
fi

echo "scripts/check.sh failed:" >&2
tail -n 80 "$LOG" | tail -c 8000 >&2
echo "Fix what failed. If a check is wrong or you can't reach something, don't work around it. Say what's blocking you." >&2
exit 2
