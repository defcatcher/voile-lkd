// FS_IOC32_GETFLAGS encodes sizeof(long) but returns one 32-bit flag word.
#include "rt32.h"
#define GETFLAGS 0x80046601u

__attribute__((used)) static void cmain(void)
{
    struct { uint32_t flags, guard; } out = { 0xffffffffu, 0xaabbccddu };
    int fd = sys3(5, "/bin/w66_getflags32", 0, 0);
    check("open file", fd >= 0);
    check_eq("regular file", sys3(54, fd, GETFLAGS, &out), 0);
    check_eq("regular file flags", out.flags, 0);
    check_eq("invalid output", sys3(54, fd, GETFLAGS, 0), -14);
    sys1(6, fd);
    check_eq("closed fd", sys3(54, fd, GETFLAGS, &out), -9);
    fd = sys3(5, "/bin", 0, 0);
    check("open directory", fd >= 0);
    out.flags = 0xffffffffu;
    check_eq("directory", sys3(54, fd, GETFLAGS, &out), 0);
    check("only casefold may be set", !(out.flags & ~0x40000000u));
    check("no overwrite past flag word", out.guard == 0xaabbccddu);
    sys1(6, fd);
    finish("w66_getflags32");
}
__asm__(".text\n.globl _start\n_start:\n  andl $-16, %esp\n  call cmain\n");
