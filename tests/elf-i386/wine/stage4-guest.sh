# Guest side of stage4.sh (dash and coreutils).
D=/home/experiment/s4
L=/opt/wine/lib/wine/wine32-programs
cd $D
wine wineboot -i; echo wineboot=$?
run() { label=$1; shift; echo "== $label"; "$@"; echo "$label rc=$?"; }
baseline() {
  run $1.c32 wine chain32.exe
  run $1.c64 wine chain64.exe
  run $1.from64 wine chain64.exe run chain32.exe
  run $1.chain wine chain64.exe feed chain32.exe run chain64.exe echo
}
rm -f $L; baseline absent
: > $L; baseline empty
printf '#%0510dchain32.exe\n' 0 > $L
run longcomment wine chain32.exe
printf '# chain64.exe other32.exe\r\nCHAIN32.EXE  \r\n\n' > $L
baseline listed
run listed.noext wine chain32
run listed.path wine 'Z:\home\experiment\s4\chain32.exe'
run listed.upper wine chain64.exe run Chain32.exe
run listed.other wine other32.exe
run listed.other64 wine chain64.exe run other32.exe
run listed.longer wine chain64.exe run xchain32.exe
run listed.child32 wine chain32.exe run other32.exe
run listed.grandchild wine other32.exe run chain32.exe
run listed.oldchain wine chain64.exe feed other32.exe run chain64.exe echo
: > $L
wineserver -k
true
