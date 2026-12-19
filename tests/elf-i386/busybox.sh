#!/bin/sh
# Witness: a static i386 busybox runs echo, ls, cat and sh -c with pipes under fexdarwin.
# usage: busybox.sh PATH_TO_BUSYBOX. The binary is not in the repository:
#   https://busybox.net/downloads/binaries/1.35.0-i686-linux-musl/busybox
#   sha256 27e409705b29937b9a6105038d9c2e3eb8dc3e2c8d606d22872dbde7f47c000f
# The guest root is a fresh directory next to this script, removed at exit.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
bb=$1
want=27e409705b29937b9a6105038d9c2e3eb8dc3e2c8d606d22872dbde7f47c000f
[ "$(shasum -a 256 "$bb" | cut -d' ' -f1)" = "$want" ] || { echo "busybox: FAIL sha256 of $bb differs"; exit 1; }
root=$(mktemp -d "$here/busybox-root.XXXXXX")
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/etc" "$root/tmp"
cp "$bb" "$root/bin/busybox"
chmod 755 "$root/bin/busybox"
for a in sh ls cat echo grep wc; do ln -s busybox "$root/bin/$a"; done
printf 'alpha\nbeta\ngamma\n' > "$root/etc/words"

pass=0; fail=0
check() { # name expected-output guest-command...
  name=$1; expected=$2; shift 2
  got=$(FEXDARWIN_LKD=1 FEXDARWIN_ROOT="$root" "$top/fexdarwin/scripts/run-with-timeout.sh" 30 \
        "$top/fexdarwin/build/host/fexdarwin-run" "$@" </dev/null 2>&1) && rc=0 || rc=$?
  if [ "$rc" = 0 ] && [ "$got" = "$expected" ]; then
    pass=$((pass + 1)); echo "ok   $name"
  else
    fail=$((fail + 1)); echo "FAIL $name (exit $rc):"; echo "$got"
  fi
}
check echo 'hello 32-bit' /bin/echo hello 32-bit
check ls 'words' /bin/ls /etc
check cat "$(printf 'alpha\nbeta\ngamma')" /bin/cat /etc/words
check 'sh -c with a pipe' '3' /bin/sh -c 'cat /etc/words | grep a | wc -l'
check 'sh substitution, redirection and exit status' "$(printf 'sub\ndone\n1')" \
  /bin/sh -c 'x=$(echo sub); echo $x; echo done > /tmp/o; cat /tmp/o; false; echo $?'
if [ "$fail" = 0 ]; then echo "busybox: PASS $pass/$pass"; else echo "busybox: FAIL $fail of $((pass + fail))"; exit 1; fi
