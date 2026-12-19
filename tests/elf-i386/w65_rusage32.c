// getrusage via int 0x80. Check the compat layout and the last writable byte.
#include "rt32.h"

static void sample(int who, const char *label)
{
    struct { int32_t before, words[18], after[18]; } buf;
    buf.before = -9;
    for (int i = 0; i < 18; ++i) buf.words[i] = buf.after[i] = -9;
    int rc = sys2(77, who, buf.words);
    check_eq(label, rc, 0);
    if (rc) return;
    int ok = buf.before == -9;
    for (int i = 0; i < 18; i++) ok &= buf.after[i] == -9;
    check("writes within the 72-byte buffer", ok);
    check("both timevals", buf.words[0] >= 0 && (uint32_t)buf.words[1] < 1000000 &&
                            buf.words[2] >= 0 && (uint32_t)buf.words[3] < 1000000);
    ok = 1;
    for (int i = 4; i < 18; ++i) ok &= buf.words[i] >= 0;
    check("all 14 counters written", ok);
    if (who == -1) {
        ok = 1;
        for (int i = 0; i < 18; ++i) ok &= buf.words[i] == 0;
        check("no child has run yet", ok);
    }
}

__attribute__((used)) static void cmain(void)
{
    sample(0, "self");
    sample(1, "thread");
    sample(-1, "children");
    check_eq("bad selector before invalid pointer", sys2(77, 2, 0), -22);
    check_eq("null output", sys2(77, 1, 0), -14);
    uint32_t addr = sys6(192, 0, 32768, 3, 0x22, -1, 0);
    check("mmap", addr < 0xfffff000u);
    if (addr < 0xfffff000u) {
        check_eq("protect next page", sys3(125, addr + 16384, 16384, 0), 0);
        check_eq("exact fit", sys2(77, 0, addr + 16384 - 72), 0);
        check_eq("one byte short", sys2(77, 0, addr + 16384 - 71), -14);
        sys2(91, addr, 32768);
    }
    finish("w65_rusage32");
}
__asm__(".text\n.globl _start\n_start:\n  andl $-16, %esp\n  call cmain\n");
