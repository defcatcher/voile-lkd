// Witness: ptrace through int $0x80 (compat_sys_ptrace and ia32_arch_ptrace of Linux v6.12). Part A: a 32-bit
// tracer of a forked 32-bit tracee. Part B: a 32-bit tracer of a 64-bit tracee (h63_tracee64). Part C: execve of
// h63_tracer64, a 64-bit tracer of a 32-bit tracee (h63_tracee32). Build and run with ptrace.sh. Every output
// buffer is filled with a pattern first: the bytes past the i386 structure must keep it.
#include "rt32.h"
#include "h63_abi.h"

#define SYS_fork 2
#define SYS_write_ 4
#define SYS_execve 11
#define SYS_getpid 20
#define SYS_ptrace 26
#define SYS_kill 37
#define SYS_signal 48
#define SYS_wait4 114
#define SYS_getuid32 199

#define EPERM_ 1
#define ESRCH_ 3
#define EIO_ 5
#define EBADF_ 9
#define EFAULT_ 14
#define EINVAL_ 22
#define ENOSYS_ 38

#define SIGKILL 9
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGSTOP 19
#define STOPPED(sig) (((sig) << 8) | 0x7f)

static int32_t pt(int req, int pid, uint32_t addr, const void* data) { return sys4(SYS_ptrace, req, pid, addr, data); }
static int32_t ptv(int req, int pid, uint32_t addr, uint32_t data) { return sys4(SYS_ptrace, req, pid, addr, data); }
static int32_t wait_for(int pid) {
  int32_t st = -1;
  if (sys4(SYS_wait4, pid, &st, 0, 0) != pid) return -1;
  return st;
}

static uint8_t buf[2048] __attribute__((aligned(16)));
static void paint(void* p, uint32_t n) {
  for (uint32_t i = 0; i < n; i++) ((volatile uint8_t*)p)[i] = 0xab;
}
static int painted(const void* p, uint32_t from, uint32_t to) {
  for (uint32_t i = from; i < to; i++)
    if (((const volatile uint8_t*)p)[i] != 0xab) return 0;
  return 1;
}
static uint32_t u32(const void* p, uint32_t off) { return *(const volatile uint32_t*)((const uint8_t*)p + off); }

// struct user_regs_struct32
enum { R_EBX, R_ECX, R_EDX, R_ESI, R_EDI, R_EBP, R_EAX, R_DS, R_ES, R_FS, R_GS, R_ORIG, R_EIP, R_CS, R_FLAGS, R_ESP, R_SS };
static uint32_t regs[20];
static int getregs(int pid) {
  paint(regs, sizeof regs);
  return pt(PT_GETREGS, pid, 0, regs);
}

/* ---- the 32-bit tracee ----------------------------------------------------------------------------- */

static volatile uint32_t word = 0x11223344;
static volatile uint32_t shared[4];
static volatile int got_usr2;
static void on_usr2(int sig) { got_usr2 = sig; }
void restorer_old(void);
__asm__(".text\n.globl restorer_old\nrestorer_old:\n  popl %eax\n  movl $119, %eax\n  int $0x80\n");

__attribute__((noinline)) uint32_t target(uint32_t v) {
  __asm__ volatile("");
  return v + 1;
}

// int3 with ebx = the address the tracer works on and st0 = 1.0; returns edi as the tracer leaves it, st0 in *f.
static uint32_t trap(volatile uint32_t* where, float* f) {
  uint32_t edi;
  __asm__ volatile("fld1\n\tmovl $0x11, %%edi\n\tint3\n\tfstps %1" : "=D"(edi), "=m"(*f) : "b"(where), "S"(0xcafe0001u));
  return edi;
}

static __attribute__((noreturn)) void tracee(void) {
  int bits = 0;
  if (pt(PT_TRACEME, 0, 0, 0) != 0) bits |= 1;
  if (pt(PT_TRACEME, 0, 0, 0) != -EPERM_) bits |= 2;
  uint32_t self = (uint32_t)sys0(SYS_getpid);
  sys2(SYS_kill, self, SIGSTOP);
  if (sys3(SYS_write_, -1, &word, 0x1234) != -EBADF_) bits |= 4;
  if (sys0(SYS_getpid) != sys0(SYS_getuid32)) bits |= 8;       // the tracer turns the first into getuid32
  if (sys0(SYS_getpid) != -ENOSYS_) bits |= 16;                // the tracer skips this one
  if (sys0(500) != -ENOSYS_) bits |= 32;                       // a number nothing implements
  float f = 0;
  uint32_t edi = trap(&word, &f);
  if (word != 0x55667788) bits |= 64;                          // POKEDATA
  if (edi != 0x22) bits |= 128;                                // SETREGS
  if (f != 2.0f) bits |= 256;                                  // SETFPREGS
  uint32_t gsword;
  __asm__ volatile("movl %%gs:0, %0\n\txorl %%eax, %%eax\n\tmovl %%eax, %%gs" : "=r"(gsword) : : "eax");
  if (gsword != 0x55667788) bits |= 512;                       // SET_THREAD_AREA and gs through SETREGS
  if (target(41) != 42) bits |= 1024;                          // the software breakpoint was removed
  sys2(SYS_kill, self, SIGUSR1);                               // suppressed by the tracer
  uint32_t sa[4] = {(uint32_t)on_usr2, 0x04000000u, (uint32_t)restorer_old, 0};
  sys3(67 /* sigaction */, SIGUSR2, sa, 0);
  sys2(SYS_kill, self, SIGUSR2);                               // passed through
  if (got_usr2 != SIGUSR2) bits |= 2048;
  shared[0] = (uint32_t)bits;
  sys1(252, bits ? 1 : 7);
  __builtin_unreachable();
}

/* ---- part A ----------------------------------------------------------------------------------------- */

static void part_a(void) {
  int child = sys0(SYS_fork);
  if (child == 0) tracee();
  check_eq("TRACEME child stops with SIGSTOP", wait_for(child), STOPPED(SIGSTOP));
  check_eq("SETOPTIONS with an unknown bit is EINVAL", ptv(PT_SETOPTIONS, child, 0, 0x80000000u), -EINVAL_);
  check_eq("SETOPTIONS TRACESYSGOOD|TRACEEXIT", ptv(PT_SETOPTIONS, child, 0, 0x41), 0);

  paint(buf, 256);
  check_eq("GETSIGINFO of the SIGSTOP", pt(PT_GETSIGINFO, child, 0, buf), 0);
  check("compat siginfo: signo, SI_USER, sender pid at 12, 128 bytes",
        u32(buf, 0) == SIGSTOP && u32(buf, 8) == 0 && u32(buf, 12) == (uint32_t)child && painted(buf, 128, 200));

  paint(buf, 64);
  check_eq("PEEKDATA", pt(PT_PEEKDATA, child, (uint32_t)&word, buf), 0);
  check("PEEKDATA writes 4 bytes", u32(buf, 0) == 0x11223344 && painted(buf, 4, 32));
  check_eq("PEEKDATA of an unmapped address is EIO", pt(PT_PEEKDATA, child, 8, buf), -EIO_);
  check_eq("PEEKDATA into a bad pointer is EFAULT", pt(PT_PEEKDATA, child, (uint32_t)&word, (void*)8), -EFAULT_);

  paint(buf, 512);
  check_eq("PEEKUSR at an unaligned offset is EIO", pt(PT_PEEKUSR, child, 3, buf), -EIO_);
  check_eq("PEEKUSR past struct user32 is EIO", pt(PT_PEEKUSR, child, 288, buf), -EIO_);
  check_eq("PEEKUSR at sizeof(struct user32)", pt(PT_PEEKUSR, child, 284, buf), 0);
  check("reads zero, 4 bytes", u32(buf, 0) == 0 && painted(buf, 4, 32));
  check_eq("POKEUSR u_debugreg[0]", ptv(PT_POKEUSR, child, 252, (uint32_t)&word), 0);
  check_eq("PEEKUSR u_debugreg[0]", pt(PT_PEEKUSR, child, 252, buf), 0);
  check_eq("is what was stored", u32(buf, 0), (uint32_t)&word);
  check_eq("enabling a hardware breakpoint is refused (EIO)", ptv(PT_POKEUSR, child, 252 + 28, 1), -EIO_);
  check_eq("SINGLESTEP is refused (EIO)", ptv(PT_SINGLESTEP, child, 0, 0), -EIO_);
  check_eq("ARCH_PRCTL is for 64-bit tracers (EIO)", ptv(PT_ARCH_PRCTL, child, 0, 0x1003), -EIO_);
  check_eq("LISTEN: EIO", ptv(PT_LISTEN, child, 0, 0), -EIO_);
  check_eq("unknown request: EIO", ptv(0x5000, child, 0, 0), -EIO_);
  check_eq("INTERRUPT without SEIZE: EIO", ptv(PT_INTERRUPT, child, 0, 0), -EIO_);
  check_eq("CONT with a bad signal: EIO", ptv(PT_CONT, child, 0, 65), -EIO_);
  paint(buf, 64);
  check_eq("GETSIGMASK with size 8", ptv(PT_GETSIGMASK, child, 8, (uint32_t)buf), 0);
  check("8 bytes", painted(buf, 8, 32));
  check_eq("GETSIGMASK with size 4 is EINVAL", ptv(PT_GETSIGMASK, child, 4, (uint32_t)buf), -EINVAL_);

  // write(-1, &word, 0x1234): entry and exit stops
  check_eq("PTRACE_SYSCALL", ptv(PT_SYSCALL, child, 0, 0), 0);
  check_eq("syscall-entry stop", wait_for(child), STOPPED(0x85));
  check_eq("GETREGS", getregs(child), 0);
  check("68 bytes", painted(regs, 68, 80));
  check_eq("orig_eax is the i386 number", regs[R_ORIG], SYS_write_);
  check_eq("eax is -ENOSYS at entry", regs[R_EAX], -ENOSYS_);
  check("ebx, ecx, edx are the arguments, cs is 0x23",
        regs[R_EBX] == 0xffffffffu && regs[R_ECX] == (uint32_t)&word && regs[R_EDX] == 0x1234 && regs[R_CS] == 0x23);
  paint(buf, 256);
  check_eq("GET_SYSCALL_INFO at entry", ptv(PT_GET_SYSCALL_INFO, child, 200, (uint32_t)buf), 80);
  check("op ENTRY, AUDIT_ARCH_I386, nr 4, the six arguments",
        buf[0] == 1 && u32(buf, 4) == 0x40000003u && u32(buf, 24) == SYS_write_ && u32(buf, 28) == 0 &&
            u32(buf, 32) == 0xffffffffu && u32(buf, 36) == 0 && u32(buf, 40) == (uint32_t)&word && u32(buf, 48) == 0x1234 &&
            painted(buf, 80, 200));
  check_eq("PEEKUSR orig_eax", pt(PT_PEEKUSR, child, 44, buf), 0);
  check_eq("is 4", u32(buf, 0), SYS_write_);
  ptv(PT_SYSCALL, child, 0, 0);
  check_eq("syscall-exit stop", wait_for(child), STOPPED(0x85));
  getregs(child);
  check("exit: eax -EBADF, orig_eax 4", regs[R_EAX] == (uint32_t)-EBADF_ && regs[R_ORIG] == SYS_write_);
  paint(buf, 256);
  check_eq("GET_SYSCALL_INFO at exit", ptv(PT_GET_SYSCALL_INFO, child, 200, (uint32_t)buf), 33);
  check("op EXIT, rval -9 sign-extended, is_error",
        buf[0] == 2 && u32(buf, 24) == (uint32_t)-EBADF_ && u32(buf, 28) == 0xffffffffu && buf[32] == 1);

  // getpid becomes getuid32: the number is read after the stop
  ptv(PT_SYSCALL, child, 0, 0);
  check_eq("entry stop of getpid", wait_for(child), STOPPED(0x85));
  check_eq("POKEUSR orig_eax = getuid32", ptv(PT_POKEUSR, child, 44, SYS_getuid32), 0);
  ptv(PT_SYSCALL, child, 0, 0);
  wait_for(child);
  getregs(child);
  check("the exit stop shows the rewritten call", regs[R_ORIG] == SYS_getuid32 && regs[R_EAX] == (uint32_t)sys0(SYS_getuid32));
  ptv(PT_SYSCALL, child, 0, 0); // the getuid32 the tracee compares with
  wait_for(child);
  ptv(PT_SYSCALL, child, 0, 0);
  wait_for(child);
  // skipped with orig_eax = -1
  ptv(PT_SYSCALL, child, 0, 0);
  check_eq("entry stop of the getpid to skip", wait_for(child), STOPPED(0x85));
  getregs(child);
  regs[R_ORIG] = 0xffffffffu;
  check_eq("SETREGS orig_eax = -1", pt(PT_SETREGS, child, 0, regs), 0);
  ptv(PT_SYSCALL, child, 0, 0);
  check_eq("a skipped call still has its exit stop", wait_for(child), STOPPED(0x85));
  getregs(child);
  check_eq("with -ENOSYS", regs[R_EAX], -ENOSYS_);
  // a number nothing implements is traced too
  ptv(PT_SYSCALL, child, 0, 0);
  wait_for(child);
  getregs(child);
  check("entry stop of an unimplemented number", regs[R_ORIG] == 500);
  ptv(PT_SYSCALL, child, 0, 0);
  check_eq("and its exit stop", wait_for(child), STOPPED(0x85));

  // int3
  check_eq("CONT", ptv(PT_CONT, child, 0, 0), 0);
  check_eq("int3 stops with SIGTRAP", wait_for(child), STOPPED(5));
  paint(buf, 256);
  pt(PT_GETSIGINFO, child, 0, buf);
  check("siginfo of int3: SIGTRAP, SI_KERNEL", u32(buf, 0) == 5 && u32(buf, 8) == 0x80);
  getregs(child);
  check("registers at the breakpoint", regs[R_EBX] == (uint32_t)&word && regs[R_ESI] == 0xcafe0001u && regs[R_EDI] == 0x11 &&
                                           regs[R_ORIG] == 0xffffffffu);
  check_eq("POKEDATA", ptv(PT_POKEDATA, child, (uint32_t)&word, 0x55667788), 0);

  paint(buf, 600);
  check_eq("GETFPREGS", pt(PT_GETFPREGS, child, 0, buf), 0);
  check("108 bytes; st0 is 1.0", painted(buf, 108, 140) && u32(buf, 28) == 0 && u32(buf, 32) == 0x80000000u &&
                                     (u32(buf, 36) & 0xffff) == 0x3fff);
  check("the high halves of cwd and swd are ones", (u32(buf, 0) >> 16) == 0xffff && (u32(buf, 4) >> 16) == 0xffff);
  *(uint32_t*)(buf + 36) = (u32(buf, 36) & 0xffff0000u) | 0x4000; // exponent of st0: 2.0
  check_eq("SETFPREGS", pt(PT_SETFPREGS, child, 0, buf), 0);
  paint(buf, 600);
  check_eq("GETFPXREGS", pt(PT_GETFPXREGS, child, 0, buf), 0);
  check("512 bytes; st0 is 2.0", painted(buf, 512, 540) && u32(buf, 36) == 0x80000000u && (u32(buf, 40) & 0xffff) == 0x4000);
  check_eq("SETFPXREGS with what was read", pt(PT_SETFPXREGS, child, 0, buf), 0);

  uint32_t iov[4] = {(uint32_t)buf, 200, 0xabababab, 0xabababab};
  paint(buf, 1200);
  check_eq("GETREGSET NT_PRSTATUS", pt(PT_GETREGSET, child, NT_PRSTATUS_, iov), 0);
  check("iov_len 68 (the i386 view), 8-byte iovec, 68 bytes", iov[1] == 68 && iov[2] == 0xabababab && painted(buf, 68, 200) &&
                                                               u32(buf, 16) == 0x11);
  iov[1] = 6;
  check_eq("an iov_len that is not a multiple of 4 is EINVAL", pt(PT_GETREGSET, child, NT_PRSTATUS_, iov), -EINVAL_);
  iov[1] = 1024;
  check_eq("NT_PRFPREG is the i387 environment", pt(PT_GETREGSET, child, NT_PRFPREG_, iov), 0);
  check_eq("108 bytes", iov[1], 108);
  iov[1] = 1024;
  check_eq("NT_PRXFPREG", pt(PT_GETREGSET, child, NT_PRXFPREG_, iov), 0);
  check_eq("512 bytes", iov[1], 512);
  iov[1] = 1200;
  check_eq("NT_X86_XSTATE", pt(PT_GETREGSET, child, NT_X86_XSTATE_, iov), 0);
  check("at least the header", iov[1] >= 576 && iov[1] % 8 == 0);
  iov[1] = 1024;
  paint(buf, 256);
  check_eq("NT_386_TLS", pt(PT_GETREGSET, child, NT_386_TLS_, iov), 0);
  check("three user_desc, entries 12 to 14", iov[1] == 48 && u32(buf, 0) == 12 && u32(buf, 16) == 13 && u32(buf, 32) == 14 &&
                                                 painted(buf, 48, 80));
  check_eq("an unknown regset is EINVAL", pt(PT_GETREGSET, child, 0x999, iov), -EINVAL_);
  check_eq("a bad iovec is EFAULT", pt(PT_GETREGSET, child, NT_PRSTATUS_, (void*)8), -EFAULT_);

  uint32_t desc[6] = {0xffffffffu, (uint32_t)&word, 0xfffff, 0x51, 0xabababab, 0xabababab};
  check_eq("SET_THREAD_AREA entry 14", pt(PT_SET_THREAD_AREA, child, 14, desc), 0);
  paint(buf, 64);
  check_eq("GET_THREAD_AREA entry 14", pt(PT_GET_THREAD_AREA, child, 14, buf), 0);
  check("base, limit, flags; 16 bytes",
        u32(buf, 0) == 14 && u32(buf, 4) == (uint32_t)&word && u32(buf, 8) == 0xfffff && u32(buf, 12) == 0x51 && painted(buf, 16, 48));
  check_eq("entry 5 is EINVAL", pt(PT_GET_THREAD_AREA, child, 5, buf), -EINVAL_);
  check_eq("entry -1 is EIO", pt(PT_GET_THREAD_AREA, child, 0xffffffffu, buf), -EIO_);
  desc[3] = 0x08 | 0x20 | 0x01 | 0x04; // a code segment, not present
  check_eq("a descriptor that is not a TLS one is EINVAL", pt(PT_SET_THREAD_AREA, child, 13, desc), -EINVAL_);

  // gs = the new entry and edi = 0x22; then a software breakpoint on target()
  getregs(child);
  regs[R_GS] = (14 << 3) | 3;
  regs[R_EDI] = 0x22;
  check_eq("SETREGS gs and edi", pt(PT_SETREGS, child, 0, regs), 0);
  uint32_t orig = 0;
  pt(PT_PEEKDATA, child, (uint32_t)target, &orig);
  check_eq("POKETEXT int3", ptv(PT_POKETEXT, child, (uint32_t)target, (orig & ~0xffu) | 0xcc), 0);
  ptv(PT_CONT, child, 0, 0);
  check_eq("the breakpoint stops the tracee", wait_for(child), STOPPED(5));
  getregs(child);
  check_eq("eip is past the int3", regs[R_EIP], (uint32_t)target + 1);
  ptv(PT_POKETEXT, child, (uint32_t)target, orig);
  regs[R_EIP] = (uint32_t)target;
  pt(PT_SETREGS, child, 0, regs);
  ptv(PT_CONT, child, 0, 0);

  check_eq("signal-delivery stop for SIGUSR1", wait_for(child), STOPPED(SIGUSR1));
  paint(buf, 256);
  pt(PT_GETSIGINFO, child, 0, buf);
  check_eq("SETSIGINFO", pt(PT_SETSIGINFO, child, 0, buf), 0);
  ptv(PT_CONT, child, 0, 0); // suppressed
  check_eq("signal-delivery stop for SIGUSR2", wait_for(child), STOPPED(SIGUSR2));
  ptv(PT_CONT, child, 0, SIGUSR2);

  check_eq("PTRACE_EVENT_EXIT stop", wait_for(child), (int32_t)((6 << 16) | 0x57f));
  paint(buf, 64);
  check_eq("GETEVENTMSG", pt(PT_GETEVENTMSG, child, 0, buf), 0);
  check("the exit status, 4 bytes", u32(buf, 0) == (7 << 8) && painted(buf, 4, 32));
  pt(PT_PEEKDATA, child, (uint32_t)&shared[0], buf);
  check_eq("every check inside the tracee passed (bit mask)", u32(buf, 0), 0);
  ptv(PT_CONT, child, 0, 0);
  check_eq("exit status 7", wait_for(child), 7 << 8);
}

static void part_attach(void) {
  int32_t fds[2];
  sys1(42 /* pipe */, fds);
  int child = sys0(SYS_fork);
  if (child == 0) {
    char c;
    for (;;) sys3(3, fds[0], &c, 1);
  }
  check_eq("PTRACE on a running tracee that is not attached is ESRCH", ptv(PT_CONT, child, 0, 0), -ESRCH_);
  check_eq("SEIZE with an address is EIO", ptv(PT_SEIZE, child, 1, 0), -EIO_);
  check_eq("SEIZE", ptv(PT_SEIZE, child, 0, 0), 0);
  check_eq("attaching twice is EPERM", ptv(PT_ATTACH, child, 0, 0), -EPERM_);
  check_eq("INTERRUPT", ptv(PT_INTERRUPT, child, 0, 0), 0);
  check_eq("PTRACE_EVENT_STOP", wait_for(child), (int32_t)((128 << 16) | 0x57f));
  check_eq("DETACH", ptv(PT_DETACH, child, 0, 0), 0);
  check_eq("ATTACH", ptv(PT_ATTACH, child, 0, 0), 0);
  check_eq("it stops with SIGSTOP", wait_for(child), STOPPED(SIGSTOP));
  check_eq("PTRACE_KILL", ptv(PT_KILL, child, 0, 0), 0);
  int32_t st = wait_for(child);
  check_eq("killed by SIGKILL", st & 0x7f, SIGKILL);
  check_eq("no such process is ESRCH", ptv(PT_ATTACH, 30000, 0, 0), -ESRCH_);
}

/* ---- part B: a 64-bit tracee ------------------------------------------------------------------------ */

static int exec_child(const char* path, int traced) {
  int child = sys0(SYS_fork);
  if (child == 0) {
    const char* argv[2] = {path, 0};
    if (traced) pt(PT_TRACEME, 0, 0, 0);
    sys3(SYS_execve, path, argv, argv + 1);
    sys1(252, 99);
  }
  return child;
}

static void part_b(void) {
  int child = exec_child("/bin/h63_tracee64", 1);
  check_eq("the exec of a 64-bit image stops with SIGTRAP", wait_for(child), STOPPED(5));
  getregs(child);
  check("32-bit view of a 64-bit tracee: cs 0x33, orig_eax 59", regs[R_CS] == 0x33 && regs[R_ORIG] == 59 && painted(regs, 68, 80));
  ptv(PT_CONT, child, 0, 0);
  check_eq("its int3", wait_for(child), STOPPED(5));
  getregs(child);
  uint32_t addr = regs[R_EBX];
  paint(buf, 64);
  check_eq("PEEKDATA in the 64-bit tracee", pt(PT_PEEKDATA, child, addr, buf), 0);
  check("4 bytes", u32(buf, 0) == 0x01020304 && painted(buf, 4, 16));
  check_eq("POKEDATA in the 64-bit tracee", ptv(PT_POKEDATA, child, addr, 0x0a0b0c0d), 0);
  uint32_t iov[4] = {(uint32_t)buf, 1024, 0xabababab, 0xabababab};
  paint(buf, 1200);
  check_eq("GETREGSET NT_PRSTATUS of a 64-bit tracee", pt(PT_GETREGSET, child, NT_PRSTATUS_, iov), 0);
  check("216 bytes: the view is the tracee's", iov[1] == 216 && iov[2] == 0xabababab && painted(buf, 216, 300) && u32(buf, 40) == addr);
  iov[1] = 68;
  check_eq("68 is not a multiple of 8: EINVAL", pt(PT_GETREGSET, child, NT_PRSTATUS_, iov), -EINVAL_);
  iov[1] = 512;
  check_eq("a 64-bit tracee has no NT_PRXFPREG", pt(PT_GETREGSET, child, NT_PRXFPREG_, iov), -EINVAL_);
  ptv(PT_SETOPTIONS, child, 0, 1);
  ptv(PT_SYSCALL, child, 0, 0);
  wait_for(child);
  paint(buf, 256);
  check_eq("GET_SYSCALL_INFO of a 64-bit call", ptv(PT_GET_SYSCALL_INFO, child, 200, (uint32_t)buf), 80);
  check("AUDIT_ARCH_X86_64, nr 39", u32(buf, 4) == 0xc000003eu && u32(buf, 24) == 39);
  ptv(PT_CONT, child, 0, 0);
  check_eq("the 64-bit tracee saw the poked word (exit 7)", wait_for(child), 7 << 8);
}

__attribute__((used)) static void cmain(void) {
  put("w63_ptrace32: ptrace through int $0x80\n");
  part_a();
  part_attach();
  part_b();
  put("part C: 64-bit tracer of a 32-bit tracee\n");
  int child = exec_child("/bin/h63_tracer64", 0);
  check_eq("h63_tracer64 passes", wait_for(child), 0);
  finish("w63_ptrace32");
}

__asm__(".text\n.globl _start\n_start:\n  andl $-16, %esp\n  call cmain\n");
