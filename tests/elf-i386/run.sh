#!/bin/bash
# Runs a witness through fexdarwin-run in LKD mode with this directory as the guest root (guest path /bin/<name>).
# Usage: run.sh [-x EXPECT_EXIT] name [name...]
set -uo pipefail
W="$(cd "$(dirname "$0")" && pwd)"
EXP="$(cd "$W/../.." && pwd)"
RUN="${RUN:-$EXP/fexdarwin/build/host/fexdarwin-run}"
TO="$EXP/fexdarwin/scripts/run-with-timeout.sh"
TIMEOUT=${TIMEOUT:-30}
EXPECT=0
if [ "${1:-}" = "-x" ]; then EXPECT="$2"; shift 2; fi
rc_all=0
for name in "$@"; do
  FEXDARWIN_LKD=1 FEXDARWIN_ROOT="$W" "$TO" "$TIMEOUT" "$RUN" ${HOSTOPT:-} "/bin/$name"
  rc=$?
  if [ "$rc" = "$EXPECT" ]; then echo "[$name] exit $rc as expected"; else echo "[$name] exit $rc (expected $EXPECT)"; rc_all=1; fi
done
exit $rc_all
