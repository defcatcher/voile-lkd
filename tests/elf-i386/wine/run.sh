#!/bin/bash
# Runs a shell script in the Wine test guest: stage3/root (a clone of the installed runtime's Debian root with voile-wine
# in /opt/wine and the i386 parts added), with its own WINEPREFIX inside that root.
# usage: run.sh PROJECT TIMEOUT 'guest shell commands'
set -u
TOP=$(cd "$1" && pwd)
ENGINE="$TOP/voile-lkd/fexdarwin"
FEXDARWIN_LKD=1 FEXDARWIN_ROOT="$TOP/stage3/root" exec "$ENGINE/scripts/run-with-timeout.sh" "$2" \
  "$ENGINE/build/host/fexdarwin-run" --env HOME=/home/experiment --env USER=experiment \
  --env PATH=/opt/wine/bin:/usr/bin:/bin --env WINEPREFIX="/home/experiment/${PREFIX:-prefix-i386-test}" ${WINEARCH:+--env WINEARCH="$WINEARCH"} \
  --env WINEDEBUG="${WINEDEBUG:-err+all,fixme-all}" --env WINEDLLOVERRIDES="mscoree,mshtml=" \
  /bin/sh -c "$3"
