#!/bin/bash
# Gathers what a runtime copy needs for a real 32-bit process (STAGE4-PLAN.md, section 5) in stage3/stage4-payload.
# The list of 32-bit programs in it is empty: the user adds the names.
# usage: stage4-payload.sh PROJECT   (after build32.sh and fexdarwin/scripts/build.sh)
set -euo pipefail
TOP=$(cd "$1" && pwd)
S3="$TOP/stage3"
P="$S3/stage4-payload"
rm -rf "$P"
mkdir -p "$P/i386-root/usr/lib"
cp -R "$S3/i386-unix" "$P/i386-unix"
cp -R "$S3/i386-root/usr/lib/i386-linux-gnu" "$P/i386-root/usr/lib/"
cp -P "$S3/i386-root/usr/lib/ld-linux.so.2" "$P/i386-root/usr/lib/"
cp "$S3/x86_64-unix/ntdll.so" "$P/ntdll.so"
cp "$TOP/voile-lkd/fexdarwin/build/host/fexdarwin-run" "$P/fexdarwin-run"
: > "$P/wine32-programs"
echo 'err+all,fixme-all,+loaddll' > "$P/winedebug"
(cd "$P" && find . -type f ! -name SHA256SUMS -exec shasum -a 256 {} + | sort -k 2 > SHA256SUMS)
du -sh "$P"
