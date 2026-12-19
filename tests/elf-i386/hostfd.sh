#!/bin/bash
# Runs w61_hostfd and counts the descriptors of its fexdarwin-run process (lsof) before and after 1000 cycles.
# Exit 0 when the guest passes and the host count does not grow.
set -uo pipefail
W="$(cd "$(dirname "$0")" && pwd)"
EXP="$(cd "$W/../.." && pwd)"
RUN="${RUN:-$EXP/fexdarwin/build/host/fexdarwin-run}"
LOG="$(mktemp -t w61)"
FEXDARWIN_LKD=1 FEXDARWIN_ROOT="$W" "$EXP/fexdarwin/scripts/run-with-timeout.sh" 60 "$RUN" /bin/w61_hostfd </dev/null >"$LOG" 2>&1 &
JOB=$!
wait_for() { for _ in $(seq 200); do grep -q "^$1" "$LOG" && return 0; sleep 0.1; done; return 1; }
count() { lsof -p "$PID" 2>/dev/null | awk '$4 ~ /^[0-9]+/' | wc -l | tr -d ' '; }
before= after=
if wait_for READY; then
  PID=$(pgrep -n -f "^$RUN /bin/w61_hostfd")
  before=$(count)
  wait_for DONE && after=$(count)
fi
wait $JOB
rc=$?
cat "$LOG"; rm -f "$LOG"
echo "host fds of pid ${PID:-?}: before=${before:-?} after=${after:-?}"
if [ "$rc" = 0 ] && [ -n "$before" ] && [ "$before" -gt 0 ] && [ -n "$after" ] && [ "$after" -le "$before" ]; then
  echo "hostfd: PASS"
else
  echo "hostfd: FAIL (guest exit $rc)"; exit 1
fi
