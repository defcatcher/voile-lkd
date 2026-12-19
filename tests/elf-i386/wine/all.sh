#!/bin/bash
# The stage 3 check from a fresh test prefix: console programs, modules with a unix side, a window through wsd with
# the 32-bit process's /proc/PID/maps, and the dependencies of the i386 unix side. Needs mingw-w64 (Homebrew) and what
# build32.sh made; stage3/root is the test guest (see README.md). Opens a small test window on the screen.
# usage: all.sh PROJECT
set -uo pipefail
TOP=$(cd "$1" && pwd)
W="$TOP/voile-lkd/tests/elf-i386/wine"
S3="$TOP/stage3"
H="$S3/root/home/experiment"
PFX=prefix-stage3-test
LOG="$S3/test-logs"
mkdir -p "$LOG" "$H"
mkdir -p -m 700 "$S3/wsd"
for p in hello:hello window:window modules:modules; do
  for arch in 32:i686 64:x86_64; do
    libs=
    [ "${p%:*}" = window ] && libs="-lgdi32 -luser32"
    [ "${p%:*}" = modules ] && libs="-lws2_32 -lbcrypt -lcrypt32 -lsecur32 -lgdi32"
    "${arch#*:}-w64-mingw32-gcc" -O1 -static -o "$H/${p%:*}${arch%:*}.exe" "$W/${p%:*}.c" $libs || exit 1
  done
done
cp "$W/suite.sh" "$H/"
# The unix sides just built, and the programs that get the 32-bit one.
WINE="$S3/root/opt/wine/lib/wine"
rm -rf "$WINE/i386-unix" && cp -R "$S3/i386-unix" "$WINE/i386-unix" || exit 1
cp "$S3/x86_64-unix/ntdll.so" "$WINE/x86_64-unix/ntdll.so" || exit 1
printf '%s\n' hello32.exe cmd.exe modules32.exe window32.exe > "$WINE/wine32-programs"
rm -rf "$H/$PFX" # the prefix this script made last time

PREFIX=$PFX "$W/run.sh" "$TOP" 150 'sh /home/experiment/suite.sh console' > "$LOG/console.log" 2>&1
"$TOP/voile-lkd/wsd/build.sh" > "$LOG/wsd-build.log" 2>&1
"$TOP/voile-lkd/fexdarwin/scripts/run-with-timeout.sh" 90 "$TOP/voile-lkd/wsd/bin/wsd" --dir "$S3/wsd" > "$LOG/wsd.log" 2>&1 &
wsd=$!
sleep 2
PREFIX=$PFX FEXDARWIN_BIND="/run/obelisk=$S3/wsd" "$W/run.sh" "$TOP" 70 'sh /home/experiment/suite.sh window' \
  > "$LOG/window.log" 2>&1
kill -ALRM $wsd 2>/dev/null # the wrapper ends its whole process group on SIGALRM
wait $wsd 2>/dev/null
"$W/deps.sh" "$TOP" > "$LOG/deps.log" 2>&1

failed=0
want() { # log, pattern
  if grep -q -- "$2" "$LOG/$1"; then echo "PASS $1: $2"; else echo "FAIL $1: $2"; failed=1; fi
}
want console.log '^wineboot=0'
want console.log '^hello64=42'
want console.log '^hello: pointer 8 bytes, wow64 0, argc 2, arg1 a'
want console.log '^hello32=43'
want console.log '^hello: pointer 4 bytes, wow64 1, argc 3, arg1 a'
want console.log '^Microsoft Windows 10'
want console.log '^cmd32=0'
want console.log '^modules64=45'
want console.log '^modules32=45'
want window.log 'r-xp /opt/wine/lib/wine/i386-unix/ntdll.so'
want window.log 'r-xp /usr/lib/i386-linux-gnu/libc.so.6'
want window.log 'mappings of 64-bit unix libraries: 0'
want window.log '^window32=44'
want window.log '^window64=44'
# libodbc.so is the one known absence: configure's fallback name, absent from the amd64 root as well.
want deps.log '^dlopen32: 33/34'
want deps.log '^FAIL libodbc.so'
exit $failed
