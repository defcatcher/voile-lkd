#!/bin/sh
# Runs the glibc witnesses. usage: run.sh DEBIAN_I386_ROOT [name ...]
# DEBIAN_I386_ROOT holds libc6, libgcc-s1 and gcc-14-base of Debian trixie i386 unpacked (see STATUS.md for the
# versions and sha256). It is copied, never written to; the copy is removed at exit.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../../.." && pwd)
src=$1; shift
[ $# -gt 0 ] || set -- w70_hello_dyn w71_threads w72_dlopen w73_segv w74_exec32 w75_net
root=$(mktemp -d "$here/guest-root.XXXXXX")
trap 'rm -rf "$root"' EXIT
cp -R "$src/." "$root/"
mkdir -p "$root/bin" "$root/tmp"
cp "$here"/bin/* "$root/bin/"
failed=0
for n in "$@"; do
  arg=; [ "$n" != w70_hello_dyn ] || arg=arg
  out=$(FEXDARWIN_LKD=1 FEXDARWIN_ROOT="$root" "$top/fexdarwin/scripts/run-with-timeout.sh" 60 \
        "$top/fexdarwin/build/host/fexdarwin-run" "/bin/$n" $arg </dev/null 2>&1) && rc=0 || rc=$?
  echo "$out"
  if [ "$rc" != 0 ] || ! echo "$out" | grep -q "PASS"; then echo "FAIL $n (exit $rc)"; failed=1; else echo "$n EXIT=0"; fi
done
exit $failed
