// 64-bit tracer of a 32-bit tracee (part C of w63_ptrace32): the 64-bit requests give the 64-bit register view,
// GETREGSET the tracee's i386 view, a syscall stop the i386 number. Exit 0 when every check passes.
#include "h63_abi.h"
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

static long sys4(long n, long a, long b, long c, long d) {
  register long r10 __asm__("r10") = d;
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10) : "rcx", "r11", "memory");
  return r;
}
static long pt(long req, long pid, long addr, const void* data) { return sys4(101, req, pid, addr, (long)data); }
static void put(const char* s) {
  long n = 0;
  while (s[n]) n++;
  sys4(1, 1, (long)s, n, 0);
}
static int bad;
static void check(const char* what, int ok) {
  put(ok ? "ok   " : "FAIL ");
  put(what);
  put("\n");
  bad |= !ok;
}
static u8 buf[1200] __attribute__((aligned(16)));
static void paint(void) {
  for (u32 i = 0; i < sizeof buf; i++) ((volatile u8*)buf)[i] = 0xab;
}
static int painted(u32 from, u32 to) {
  for (u32 i = from; i < to; i++)
    if (((volatile u8*)buf)[i] != 0xab) return 0;
  return 1;
}
static u64 u64_at(u32 off) { return *(volatile u64*)(buf + off); }
static u32 u32_at(u32 off) { return *(volatile u32*)(buf + off); }
static int wait_for(long pid) {
  int st = -1;
  return sys4(61, pid, (long)&st, 0, 0) == pid ? st : -1;
}
// struct user_regs_struct, in words
enum { RBX = 5, RSI = 13, ORIG = 15, RIP = 16, CS = 17 };
static u64 regs[28];

__attribute__((used)) static void cmain(void) {
  long child = sys4(57 /* fork */, 0, 0, 0, 0);
  if (child == 0) {
    static const char* const argv[2] = {"/bin/h63_tracee32", 0};
    pt(PT_TRACEME, 0, 0, 0);
    sys4(59, (long)argv[0], (long)argv, (long)(argv + 1), 0);
    sys4(231, 99, 0, 0, 0);
  }
  check("the exec of a 32-bit image stops with SIGTRAP", wait_for(child) == 0x57f);
  regs[27] = 0xabababababababab;
  check("GETREGS is the 64-bit view", pt(PT_GETREGS, child, 0, regs) == 0 && regs[27] == 0xabababababababab);
  check("cs 0x23, orig_rax is the ia32 execve", regs[CS] == 0x23 && regs[ORIG] == 11);
  pt(PT_CONT, child, 0, 0);
  check("int3", wait_for(child) == 0x57f);
  pt(PT_GETREGS, child, 0, regs);
  u64 addr = regs[RBX];
  check("rsi holds esi", (u32)regs[RSI] == 0xcafe0002u);
  paint();
  check("PEEKDATA reads 8 bytes for a 64-bit tracer",
        pt(PT_PEEKDATA, child, addr, buf) == 0 && u64_at(0) == 0x0506070801020304ull && painted(8, 32));
  check("POKEDATA", pt(PT_POKEDATA, child, addr, (void*)0x050607080a0b0c0dull) == 0);
  u64 iov[2] = {(u64)buf, 1024};
  paint();
  check("GETREGSET NT_PRSTATUS is the tracee's i386 view: 68 bytes",
        pt(PT_GETREGSET, child, NT_PRSTATUS_, iov) == 0 && iov[1] == 68 && painted(68, 128) && u32_at(0) == (u32)addr &&
            u32_at(52) == 0x23);
  iov[1] = 70;
  check("its element size is 4: 70 is EINVAL", pt(PT_GETREGSET, child, NT_PRSTATUS_, iov) == -22);
  iov[1] = 1024;
  check("NT_PRXFPREG of the 32-bit tracee", pt(PT_GETREGSET, child, NT_PRXFPREG_, iov) == 0 && iov[1] == 512);
  iov[1] = 68;
  pt(PT_GETREGSET, child, NT_PRSTATUS_, iov);
  *(u32*)(buf + 16) = 0x1234; // edi
  check("SETREGSET in the 32-bit view", pt(PT_SETREGSET, child, NT_PRSTATUS_, iov) == 0 && iov[1] == 68);
  paint();
  check("GET_THREAD_AREA from a 64-bit tracer",
        pt(PT_GET_THREAD_AREA, child, 12, buf) == 0 && u32_at(0) == 12 && painted(16, 48));
  pt(PT_SETOPTIONS, child, 0, (void*)1);
  pt(PT_SYSCALL, child, 0, 0);
  check("syscall-entry stop with TRACESYSGOOD", wait_for(child) == 0x857f);
  pt(PT_GETREGS, child, 0, regs);
  check("orig_rax is the i386 number", regs[ORIG] == 4 && (u32)regs[RBX] == 0xffffffffu);
  paint();
  check("GET_SYSCALL_INFO", pt(PT_GET_SYSCALL_INFO, child, 200, buf) == 80);
  check("AUDIT_ARCH_I386, nr 4, 32-bit arguments",
        u32_at(4) == 0x40000003u && u64_at(24) == 4 && u64_at(32) == 0xffffffffu && u64_at(40) == 0x2222 && u64_at(48) == 3);
  pt(PT_SYSCALL, child, 0, 0);
  wait_for(child);
  paint();
  pt(PT_GET_SYSCALL_INFO, child, 200, buf);
  check("exit: rval -9 sign-extended from eax", u64_at(24) == (u64)-9 && buf[32] == 1);
  pt(PT_CONT, child, 0, 0);
  check("the 32-bit tracee saw the 8-byte poke", wait_for(child) == 7 << 8);
  sys4(231, bad, 0, 0, 0);
}
__asm__(".text\n.globl _start\n_start:\n  and $-16, %rsp\n  call cmain\n");
