#!/usr/bin/env python3
"""Generate malformed ELF32/ELF64 fixtures in bin/ for w52_loader_neg."""
import os
import stat
import struct
import sys

W = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(W, "bin")
os.makedirs(OUT, exist_ok=True)

INTERP = b"/no-such-interpreter\0"
BAD_INTERP = b"/bin/bad_interp\0"
OK_INTERP = b"/bin/e64_okinterp\0"
OK_INTERP32 = b"/bin/e32_okinterp\0"
E64_INTERP_BIN = b"/bin/e64_okinterp\0"
E32_INTERP_BIN = b"/bin/e32_okinterp\0"


def put_phdr(b, is64, phentsize, idx, ptype, off, filesz, vaddr=0x400000, flags=5, memsz=None, align=4096):
    p = 64 + idx * phentsize
    if memsz is None:
        memsz = filesz
    if is64:
        struct.pack_into("<IIQQQQQQ", b, p, ptype, flags, off, vaddr, vaddr, filesz, memsz, align)
    else:
        struct.pack_into("<IIIIIIII", b, p, ptype, off, vaddr, vaddr, filesz, memsz, flags, align)


def hdr(is64, phentsize, phnum, phoff=64):
    b = bytearray(512)
    b[0:4] = b"\x7fELF"
    b[4] = 2 if is64 else 1
    b[5] = 1
    b[6] = 1
    struct.pack_into("<HHI", b, 16, 2, 62 if is64 else 3, 1)
    if is64:
        struct.pack_into("<Q", b, 32, phoff)
        struct.pack_into("<HHH", b, 52, 64, phentsize, phnum)
    else:
        struct.pack_into("<I", b, 28, phoff)
        struct.pack_into("<HHH", b, 40, 52, phentsize, phnum)
    return b


def phdr(b, is64, phentsize, idx, ptype, off, filesz):
    p = 64 + idx * phentsize
    if is64:
        struct.pack_into("<IIQQQQQQ", b, p, ptype, 5, off, 0x400000, 0, filesz, filesz, 4096)
    else:
        struct.pack_into("<IIIIIIII", b, p, ptype, off, 0x400000, 0, filesz, filesz, 5, 4096)


def emit(name, data, n):
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(bytes(data[:n]))
    os.chmod(path, 0o755)


for is64 in (False, True):
    ps = 56 if is64 else 32
    tag = "e64" if is64 else "e32"
    emit(f"{tag}_phentsize", hdr(is64, ps - 1, 1), 128)
    emit(f"{tag}_phnum0", hdr(is64, ps, 0), 128)
    many = 1171 if is64 else 2049
    emit(f"{tag}_toomany", hdr(is64, ps, many), 128)
    emit(f"{tag}_trunc", hdr(is64, ps, 2), 80)
    b = hdr(is64, ps, 1)
    phdr(b, is64, ps, 0, 3, 128, len(INTERP))
    b[128:128 + len(INTERP)] = INTERP
    emit(f"{tag}_interp", b, 256)
    b = hdr(is64, ps, 1)
    phdr(b, is64, ps, 0, 3, 128, len(BAD_INTERP))
    b[128:128 + len(BAD_INTERP)] = BAD_INTERP
    emit(f"{tag}_interp_bad", b, 256)

# An existing file that is not an ELF interpreter (64+ bytes, so Linux elf_read succeeds and
# the magic check returns ELIBBAD).
with open(os.path.join(OUT, "bad_interp"), "wb") as f:
    f.write(b"not an ELF interpreter\n" + b"\x55" * 128)
os.chmod(os.path.join(OUT, "bad_interp"), 0o755)

# Minimal valid ELF64 interpreter: PT_LOAD at 0x400000 with exit(0) code.
ip = bytearray(256)
ip[0:4] = b"\x7fELF"
ip[4] = 2
ip[5] = 1
ip[6] = 1
struct.pack_into("<HHI", ip, 16, 2, 62, 1)
struct.pack_into("<Q", ip, 24, 0x400000 + 120)  # e_entry = code at offset 120
struct.pack_into("<Q", ip, 32, 64)
struct.pack_into("<HHH", ip, 52, 64, 56, 1)
put_phdr(ip, True, 56, 0, 1, 0, 256, 0x400000, 5, 256, 4096)
ip[120:131] = b"\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05\xeb\xfe"
with open(os.path.join(OUT, "e64_okinterp"), "wb") as f:
    f.write(ip)
os.chmod(os.path.join(OUT, "e64_okinterp"), 0o755)

# Dynamic ELF64 executable with a valid PT_INTERP: entry is never reached because the interpreter exits 0.
b = hdr(True, 56, 2, 64)
put_phdr(b, True, 56, 0, 1, 0, 512, 0x400000, 5, 512, 4096)
put_phdr(b, True, 56, 1, 3, 256, len(OK_INTERP))
b[256:256 + len(OK_INTERP)] = OK_INTERP
emit("e64_dyn_ok", b, 512)
# Minimal valid ELF32 interpreter (header and one PT_LOAD; used only for the class mismatch test).
ip32 = bytearray(256)
ip32[0:4] = b"\x7fELF"
ip32[4] = 1
ip32[5] = 1
ip32[6] = 1
struct.pack_into("<HHI", ip32, 16, 2, 3, 1)
struct.pack_into("<I", ip32, 24, 0x400000 + 120)
struct.pack_into("<I", ip32, 28, 64)
struct.pack_into("<HHH", ip32, 40, 52, 32, 1)
put_phdr(ip32, False, 32, 0, 1, 0, 256, 0x400000, 5, 256, 4096)
with open(os.path.join(OUT, "e32_okinterp"), "wb") as f:
    f.write(ip32)
os.chmod(os.path.join(OUT, "e32_okinterp"), 0o755)

# Class mismatches: 32-bit executable with a 64-bit interpreter and the other way round (Linux ELIBBAD).
b = hdr(False, 32, 1, 64)
phdr(b, False, 32, 0, 3, 128, len(E64_INTERP_BIN))
b[128:128 + len(E64_INTERP_BIN)] = E64_INTERP_BIN
emit("e32_interp64", b, 256)
b = hdr(True, 56, 1, 64)
phdr(b, True, 56, 0, 3, 128, len(E32_INTERP_BIN))
b[128:128 + len(E32_INTERP_BIN)] = E32_INTERP_BIN
emit("e64_interp32", b, 256)

print("gen-bad-elf: fixtures in", OUT)

# A file dated 1960, for w60_regress32: stat64 must truncate the time, not fail.
with open(os.path.join(OUT, "old_file"), "wb") as f:
    f.write(b"old\n")
os.utime(os.path.join(OUT, "old_file"), (-315619200, -315619200))
