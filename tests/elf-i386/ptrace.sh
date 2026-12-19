#!/bin/bash
# Builds w63_ptrace32 with its helpers (two of them 64-bit) and runs it.
set -euo pipefail
W="$(cd "$(dirname "$0")" && pwd)"
"$W/build.sh" w63_ptrace32.c h63_tracee32.c >/dev/null
EXP="$(cd "$W/../.." && pwd)"
PY="${PY:-$EXP/tools/venv/bin/python}"
for n in h63_tracee64 h63_tracer64; do
  "$PY" -m ziglang cc -target x86_64-linux-musl -static -nostdlib -ffreestanding -fno-stack-protector -fno-builtin \
    -fno-pie -no-pie -O1 -g0 -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,-z,norelro \
    -Wl,--image-base=0x400000 -Wl,--build-id=none -o "$W/bin/$n" "$W/$n.c"
done
TIMEOUT=${TIMEOUT:-60} "$W/run.sh" w63_ptrace32
