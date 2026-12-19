#!/bin/bash
# The stage 4 check without the game: a clone of the installed runtime (which is only read) takes the payload by the
# commands of STAGE4-PLAN.md section 5, runs the program-list cases, and the rollback commands of section 6 are tried
# on a stand-in of the Obelisk folder.
# usage: stage4.sh PROJECT   (after stage4-payload.sh; needs mingw-w64)
set -uo pipefail
TOP=$(cd "$1" && pwd)
W="$TOP/voile-lkd/tests/elf-i386/wine"
S="$TOP/stage3/stage4-payload"
T="$TOP/stage3/stage4-test"                                                  # made by this script
L="$HOME/Library/Application Support/com.zagrios.obelisk"
R="$L/Voile/v26.3.0-27"
C="$T/Voile/current"
P="$T/Prefixes/game"
LOG="$TOP/stage3/test-logs"
failed=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }

rm -rf "$T"
mkdir -p "$T/Voile" "$P" "$LOG"
touch "$T/start"
echo before > "$P/marker"
cp -cR "$P" "$P.before-i386"
cp -cR "$R" "$C" || exit 1

cp "$S/fexdarwin-run" "$C/linux/engine/fexdarwin-run"
cp "$S/ntdll.so"      "$C/linux/wine/lib/wine/x86_64-unix/ntdll.so"
cp -R "$S/i386-unix"  "$C/linux/wine/lib/wine/i386-unix"
cp -R "$S/i386-root/usr/lib/i386-linux-gnu" "$C/linux/root/usr/lib/"
cp -P "$S/i386-root/usr/lib/ld-linux.so.2"  "$C/linux/root/usr/lib/"
cp "$S/wine32-programs" "$C/linux/wine/lib/wine/"
cp "$S/winedebug" "$C/winedebug"
check "engine signature" 'codesign -dv "$C/linux/engine/fexdarwin-run" 2>/dev/null'
check "the list is empty by default" '[ -f "$C/linux/wine/lib/wine/wine32-programs" -a ! -s "$C/linux/wine/lib/wine/wine32-programs" ]'

D="$C/linux/root/home/experiment/s4"
mkdir -p "$D"
i686-w64-mingw32-gcc -O1 -static -o "$D/chain32.exe" "$W/chain.c" || exit 1
x86_64-w64-mingw32-gcc -O1 -static -o "$D/chain64.exe" "$W/chain.c" || exit 1
cp "$D/chain32.exe" "$D/other32.exe"
cp "$D/chain32.exe" "$D/xchain32.exe"
cp "$W/stage4-guest.sh" "$D/"

FEXDARWIN_LKD=1 FEXDARWIN_ROOT="$C/linux/root" FEXDARWIN_BIND="/opt/wine=$C/linux/wine" \
  "$TOP/voile-lkd/fexdarwin/scripts/run-with-timeout.sh" 240 "$C/linux/engine/fexdarwin-run" \
  --env HOME=/home/experiment --env USER=experiment --env PATH=/opt/wine/bin:/usr/bin:/bin \
  --env WINEPREFIX=/home/experiment/s4/prefix --env WINEDEBUG=err+all,fixme-all \
  --env WINEDLLOVERRIDES=mscoree,mshtml= /bin/sh /home/experiment/s4/stage4-guest.sh > "$LOG/stage4.log" 2>&1
tr -d '\r' < "$LOG/stage4.log" > "$LOG/stage4.txt"

# The lines between "== label" and "label rc=N", joined.
block() { awk -v l="$1" '$0=="== "l{on=1;next} on&&index($0,l" rc=")==1{print;exit} on&&/^chain:/{print}' "$LOG/stage4.txt" | paste -sd';' -; }
expect() { # label, expected block
  local got want=$2; got=$(block "$1")
  check "$1" '[ "$got" = "$want" ]'
  [ "$got" = "$want" ] || printf '  want %s\n  got  %s\n' "$want" "$got"
}
o32() { echo "chain: ${1} 32-bit x86_64-unix"; }
n32() { echo "chain: ${1} 32-bit i386-unix"; }
w64="chain: chain64.exe 64-bit x86_64-unix"
chain() { echo "$w64;$1;$w64;chain: got ping;chain: child exit 42;$2.chain rc=42"; }

check "wineboot" 'grep -q "^wineboot=0" "$LOG/stage4.txt"'
for s in absent empty; do
  expect $s.c32 "$(o32 chain32.exe);$s.c32 rc=7"
  expect $s.c64 "$w64;$s.c64 rc=7"
  expect $s.from64 "$w64;$(o32 chain32.exe);$s.from64 rc=7"
  expect $s.chain "$(chain "$(o32 chain32.exe)" $s)"
done
expect longcomment "$(o32 chain32.exe);longcomment rc=7"
expect listed.c32 "$(n32 chain32.exe);listed.c32 rc=7"
expect listed.c64 "$w64;listed.c64 rc=7"
expect listed.from64 "$w64;$(n32 chain32.exe);listed.from64 rc=7"
expect listed.chain "$(chain "$(n32 chain32.exe)" listed)"
expect listed.noext "$(n32 chain32.exe);listed.noext rc=7"
expect listed.path "$(n32 chain32.exe);listed.path rc=7"
expect listed.upper "$w64;$(n32 Chain32.exe);listed.upper rc=7"
expect listed.other "$(o32 other32.exe);listed.other rc=7"
expect listed.other64 "$w64;$(o32 other32.exe);listed.other64 rc=7"
expect listed.longer "$w64;$(o32 xchain32.exe);listed.longer rc=7"
expect listed.child32 "$(n32 chain32.exe);$(o32 other32.exe);listed.child32 rc=7"
expect listed.grandchild "$(o32 other32.exe);$(n32 chain32.exe);listed.grandchild rc=7"
expect listed.oldchain "$(chain "$(o32 other32.exe)" listed | sed 's/listed\.chain/listed.oldchain/')"

# Section 6, on the stand-in: nothing is deleted, the copy and the prefix are only renamed.
echo after > "$P/marker"
mv "$C" "$C.off" && mv "$P" "$P.after-test" && mv "$P.before-i386" "$P"
check "rollback command" '[ ! -e "$C" -a -d "$C.off" -a "$(cat "$P/marker")" = before -a "$(cat "$P.after-test/marker")" = after ]'
check "the installed runtime was not written" '[ -z "$(find "$R" -newer "$T/start" -print | head -1)" ]'
exit $failed
