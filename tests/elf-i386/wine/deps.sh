#!/bin/bash
# Dependencies of the 32-bit unix side: the DT_NEEDED of every file of stage3/i386-unix and the SONAME_* that config.h
# names for dlopen must exist in the guest root and load in an i386 process.
# usage: deps.sh PROJECT
set -euo pipefail
TOP=$(cd "$1" && pwd)
W="$TOP/voile-lkd/tests/elf-i386/wine"
ROOT="$TOP/stage3/root"
UNIX="$TOP/stage3/i386-unix"
needed=$(for f in "$UNIX"/*; do /opt/homebrew/opt/llvm/bin/llvm-readelf -d "$f" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'; done | sort -u)
sonames=$(sed -n 's/^#define SONAME_[A-Z0-9_]* "\(.*\)"/\1/p' "$TOP/stage3/obj/wine32/include/config.h" | sort -u)
echo "DT_NEEDED: $(echo $needed)"
echo "SONAME_*:  $(echo $sonames)"
{ echo /opt/wine/lib/wine/i386-unix/ntdll.so
  echo /opt/wine/lib/wine/i386-unix/win32u.so   # the other modules name it in DT_NEEDED, with no path
  for f in "$UNIX"/*.so; do case ${f##*/} in ntdll.so|win32u.so) ;; *) echo "/opt/wine/lib/wine/i386-unix/${f##*/}" ;; esac; done
  for n in $needed $sonames; do [ "$n" = ntdll.so ] || [ "$n" = win32u.so ] || echo "$n"; done | sort -u
} > "$ROOT/home/experiment/dlopen.list"
export ZIG_GLOBAL_CACHE_DIR="$TOP/stage3/zig-cache" ZIG_LOCAL_CACHE_DIR="$TOP/stage3/zig-cache-local"
"$TOP/voile-lkd/tools/venv/bin/python" -m ziglang cc -target x86-linux-gnu.2.36 -O1 -o "$ROOT/home/experiment/dlopen32" \
  "$W/dlopen32.c" -ldl
PREFIX=unused "$W/run.sh" "$TOP" 60 '/home/experiment/dlopen32 /home/experiment/dlopen.list'
