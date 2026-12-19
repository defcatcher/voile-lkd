#!/bin/bash
# Builds the i386 witnesses with the private zig toolchain: zig cc -target x86-linux-musl, -nostdlib, static, no PIE,
# 16 KiB segment alignment. The image is linked at 0x400000 (below 4 GiB). Output: bin/<name>.
set -euo pipefail
W="$(cd "$(dirname "$0")" && pwd)"
EXP="$(cd "$W/../.." && pwd)"
PY="${PY:-$EXP/tools/venv/bin/python}"
CC=("$PY" -m ziglang cc -target x86-linux-musl)
COMMON=(-static -nostdlib -ffreestanding -fno-stack-protector -fno-builtin -fno-pie -no-pie -O1 -g0
        -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,-z,norelro
        -Wl,--image-base=0x400000 -Wl,--build-id=none)
mkdir -p "$W/bin"
for src in "$@"; do
  name=$(basename "$src" .c)
  echo "+ ${CC[*]} ${COMMON[*]} -o bin/$name $src"
  "${CC[@]}" "${COMMON[@]}" -o "$W/bin/$name" "$W/$src"
done
