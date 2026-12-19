#!/bin/sh
# Builds the glibc witnesses into bin/. The i386 ones are dynamic, linked by zig against glibc 2.36 stubs; they run on
# the Debian glibc of the guest root (run.sh). w74_exec64 is static x86-64.
set -eu
cd "$(dirname "$0")"
zig() { "$(cd ../../.. && pwd)/tools/venv/bin/python" -m ziglang "$@"; }
mkdir -p bin
for n in w70_hello_dyn w71_threads w72_dlopen w73_segv w75_net; do
  zig cc -target x86-linux-gnu.2.36 -O1 -o bin/$n $n.c -lpthread -ldl -lm
done
zig cc -target x86-linux-gnu.2.36 -O1 -o bin/w74_exec32 w74_exec.c
zig cc -target x86_64-linux-musl -static -O1 -o bin/w74_exec64 w74_exec.c
