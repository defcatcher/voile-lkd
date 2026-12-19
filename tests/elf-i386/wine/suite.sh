# Guest side of the Wine stage test (dash, coreutils only: the root has no grep). Run by all.sh inside the guest.
H=/home/experiment
case $1 in
console)
  wine wineboot -i; echo wineboot=$?
  wine $H/hello64.exe a; echo hello64=$?
  wine $H/hello32.exe a b; echo hello32=$?
  wine 'C:\windows\syswow64\cmd.exe' /c ver; echo cmd32=$?
  wine $H/modules64.exe; echo modules64=$?
  wine $H/modules32.exe; echo modules32=$?
  ;;
window)
  wine $H/window32.exe stay 12 & w=$!
  sleep 9
  for p in /proc/[0-9]*; do
    maps=$(cat $p/maps 2>/dev/null) || continue
    case $maps in *i386-unix/ntdll.so*) ;; *) continue ;; esac
    case $maps in *window32.exe*) ;; *) continue ;; esac
    echo "maps of $p:"
    wide=0
    while read -r range perm off dev ino path; do
      case $path in *x86_64-unix*|*x86_64-linux-gnu*) wide=$((wide + 1)) ;; esac
      case "$perm $path" in
        *x*' '*i386-unix/*|*x*' '*/libc.so.6|*x*' '*/ld-linux.so.2|*x*' '*i386-linux-gnu/libfreetype*) echo "  $range $perm $path" ;;
      esac
    done < $p/maps
    echo "  mappings of 64-bit unix libraries: $wide"
  done
  wait $w; echo window32=$?
  wine $H/window64.exe; echo window64=$?
  ;;
esac
wineserver -k
true
