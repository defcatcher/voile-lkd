// Witness: stage 1c processes and signals through int $0x80 in a static 32-bit ELF: fork, vfork, clone with
// CLONE_SETTLS, execve 32 -> 32, waitpid/wait4, pipes, SIGCHLD, i386 signal frames and sigreturn.
#include "rt32.h"

#define SYS_exit 1
#define SYS_fork 2
#define SYS_read 3
#define SYS_write_ 4
#define SYS_close 6
#define SYS_waitpid 7
#define SYS_execve 11
#define SYS_getpid 20
#define SYS_kill 37
#define SYS_pipe 42
#define SYS_getppid 64
#define SYS_munmap 91
#define SYS_wait4 114
#define SYS_clone 120
#define SYS_rt_sigaction 174
#define SYS_rt_sigprocmask 175
#define SYS_rt_sigpending 176
#define SYS_sigaltstack 186
#define SYS_vfork 190
#define SYS_mmap2 192
#define SYS_fcntl64 221
#define SYS_set_thread_area 243
#define SYS_tgkill 270
#define SYS_pipe2 331

#define SIGUSR1 10
#define SIGSEGV 11
#define SIGUSR2 12
#define SIGCHLD 17
#define SA_SIGINFO 4u
#define SA_RESTORER 0x04000000u
#define SA_ONSTACK 0x08000000u
#define SA_RESTART 0x10000000u
#define O_CLOEXEC 02000000

struct sigaction32 { uint32_t handler, flags, restorer, mask[2]; };
struct user_desc { uint32_t entry_number, base_addr, limit, flags; };
struct sigcontext32 {
  uint16_t gs, gsh, fs, fsh, es, esh, ds, dsh;
  uint32_t di, si, bp, sp, bx, dx, cx, ax, trapno, err, ip;
  uint16_t cs, csh;
  uint32_t flags, sp_at_signal;
  uint16_t ss, ssh;
  uint32_t fpstate, oldmask, cr2;
};
struct ucontext32 {
  uint32_t uc_flags, uc_link, ss_sp;
  int32_t ss_flags;
  uint32_t ss_size;
  struct sigcontext32 mc;
  uint32_t sigmask[2];
};
_Static_assert(sizeof(struct sigcontext32) == 88, "sigcontext_32");
_Static_assert(offsetof(struct ucontext32, mc) == 20, "ucontext_ia32 mcontext");
struct siginfo32 { int32_t signo, errno_, code; int32_t pid; uint32_t uid; int32_t status; int32_t rest[26]; };
_Static_assert(sizeof(struct siginfo32) == 128, "compat_siginfo");

void restorer_rt(void);
void restorer_old(void);
__asm__(".text\n"
        ".globl restorer_rt\nrestorer_rt:\n  movl $173, %eax\n  int $0x80\n"
        ".globl restorer_old\nrestorer_old:\n  popl %eax\n  movl $119, %eax\n  int $0x80\n");

static int set_action(int sig, void* handler, uint32_t flags, void* restorer) {
  struct sigaction32 sa = {(uint32_t)handler, flags, (uint32_t)restorer, {0, 0}};
  return sys4(SYS_rt_sigaction, sig, &sa, 0, 8);
}

static volatile uint32_t tls_block[4];
static uint32_t tls_selector;
static uint32_t read_gs(void) {
  uint32_t v;
  __asm__ volatile("movl %%gs:0, %0" : "=r"(v));
  return v;
}
static uint32_t gs_reg(void) {
  uint32_t v;
  __asm__ volatile("movl %%gs, %0" : "=r"(v));
  return v & 0xffff;
}
static int setup_tls(void) {
  struct user_desc d = {(uint32_t)-1, (uint32_t)tls_block, 0xfffff, 0x51 /* 32bit, pages, useable */};
  tls_block[0] = 0x715c0de1u;
  if (sys1(SYS_set_thread_area, &d) != 0) return 0;
  tls_selector = (d.entry_number << 3) | 3;
  __asm__ volatile("movl %0, %%gs" : : "r"(tls_selector));
  return read_gs() == 0x715c0de1u;
}

// ---- handlers ----
static volatile int hits, last_sig, handler_gs_ok, frame_ok, on_alt, chld_hits;
static volatile int chld_code, chld_pid, chld_status;
static volatile uint32_t entry_sp;
static uint8_t alt_stack[16384] __attribute__((aligned(16)));

static void on_plain(int sig) {
  hits++;
  last_sig = sig;
  handler_gs_ok = read_gs() == 0x715c0de1u;
  uint32_t dirty = 0xbadc0de;
  __asm__ volatile("movd %0, %%xmm7\n\tfld1\n\tfstp %%st(0)" : : "r"(dirty));
  uint32_t probe;
  __asm__ volatile("movl %%esp, %0" : "=r"(probe));
  on_alt = probe >= (uint32_t)alt_stack && probe < (uint32_t)alt_stack + sizeof alt_stack;
}

static void on_info(int sig, struct siginfo32* info, struct ucontext32* uc) {
  hits++;
  last_sig = sig;
  frame_ok = info->signo == sig && uc->mc.cs == 0x23 && uc->mc.ds == 0x2b && uc->mc.fpstate != 0 && uc->mc.sp != 0;
}

static void on_chld(int sig, struct siginfo32* info, struct ucontext32* uc) {
  (void)uc;
  chld_hits++;
  chld_code = info->code;
  chld_pid = info->pid;
  chld_status = info->status;
  handler_gs_ok = sig == SIGCHLD && read_gs() == 0x715c0de1u;
}

static void on_segv(int sig, struct siginfo32* info, struct ucontext32* uc) {
  hits++;
  last_sig = sig;
  frame_ok = info->signo == SIGSEGV && info->pid == 0 /* si_addr */ && uc->mc.trapno == 14 && uc->mc.cx == 0;
  uc->mc.ip += 2;  // past mov (%ecx), %eax
  uc->mc.ax = 0x600d;
  uc->mc.bx = 0x1234abcd;
}

// kill(getpid(), sig) with patterns in every register int $0x80 preserves; returns a mask of the changed ones.
uint32_t kill_checking_registers(uint32_t pid, uint32_t sig);
__asm__(".text\n"
        ".globl kill_checking_registers\n"
        "kill_checking_registers:\n"
        "  pushl %ebp\n  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  movl 20(%esp), %ebx\n"
        "  movl 24(%esp), %ecx\n"
        "  movl $0x11112222, %edx\n"
        "  movl $0x33334444, %esi\n"
        "  movl $0x55556666, %edi\n"
        "  movl $0x77778888, %ebp\n"
        "  movl $37, %eax\n"
        "  stc\n"
        "  int $0x80\n"
        "  setnc %al\n"  // CF must survive the handler
        "  movzbl %al, %eax\n"
        "  cmpl 20(%esp), %ebx\n  je 1f\n  orl $2, %eax\n1:\n"
        "  cmpl 24(%esp), %ecx\n  je 1f\n  orl $4, %eax\n1:\n"
        "  cmpl $0x11112222, %edx\n  je 1f\n  orl $8, %eax\n1:\n"
        "  cmpl $0x33334444, %esi\n  je 1f\n  orl $16, %eax\n1:\n"
        "  cmpl $0x55556666, %edi\n  je 1f\n  orl $32, %eax\n1:\n"
        "  cmpl $0x77778888, %ebp\n  je 1f\n  orl $64, %eax\n1:\n"
        "  popl %edi\n  popl %esi\n  popl %ebx\n  popl %ebp\n"
        "  ret\n");

// Records esp at handler entry, then returns through the frame's restorer.
void on_entry(int sig);
__asm__(".text\n.globl on_entry\non_entry:\n  movl %esp, entry_sp_raw\n  ret\n");
uint32_t entry_sp_raw;

// vfork: the child stores into the shared memory and exits; returns the child pid in the parent.
int32_t vfork_probe(volatile uint32_t* out);
__asm__(".text\n"
        ".globl vfork_probe\n"
        "vfork_probe:\n"
        "  movl 4(%esp), %ecx\n"
        "  movl $190, %eax\n"
        "  int $0x80\n"
        "  testl %eax, %eax\n"
        "  jnz 1f\n"
        "  movl $0xfeedface, (%ecx)\n"
        "  movl $1, %eax\n"
        "  movl $3, %ebx\n"
        "  int $0x80\n"
        "1:\n  ret\n");

// clone(CLONE_VM|CLONE_VFORK|CLONE_SETTLS|SIGCHLD): the child stores %gs:0 and its esp, then exits.
int32_t clone_tls_probe(void* stack, struct user_desc* desc, volatile uint32_t* out);
__asm__(".text\n"
        ".globl clone_tls_probe\n"
        "clone_tls_probe:\n"
        "  pushl %ebx\n  pushl %esi\n  pushl %edi\n"
        "  movl $0x00084111, %ebx\n"  // VM|VFORK|SETTLS|SIGCHLD
        "  movl 16(%esp), %ecx\n"     // stack
        "  xorl %edx, %edx\n"         // ptid
        "  movl 20(%esp), %esi\n"     // tls
        "  movl 24(%esp), %edi\n"     // ctid slot carries the output pointer for the child
        "  movl $120, %eax\n"
        "  int $0x80\n"
        "  testl %eax, %eax\n"
        "  jnz 1f\n"
        "  movl %gs:0, %eax\n"
        "  movl %eax, (%edi)\n"
        "  movl %esp, 4(%edi)\n"
        "  movl $1, %eax\n"
        "  xorl %ebx, %ebx\n"
        "  int $0x80\n"
        "1:\n  popl %edi\n  popl %esi\n  popl %ebx\n  ret\n");

static int str_eq(const char* a, const char* b) {
  while (*a && *a == *b) a++, b++;
  return *a == *b;
}
static uint32_t parse(const char* s) {
  uint32_t v = 0;
  while (*s >= '0' && *s <= '9') v = v * 10 + (uint32_t)(*s++ - '0');
  return v;
}

// The execve'd image: 0 bit set per failed expectation, reported through the exit code.
static void child_main(int argc, char** argv, char** envp) {
  int bad = 0;
  if (argc != 5 || !str_eq(argv[2], "two words") || !str_eq(argv[0], "w55-child")) bad |= 1;
  if (!envp[0] || !str_eq(envp[0], "KEY=value") || envp[1]) bad |= 2;
  struct sigaction32 old = {1, 1, 1, {1, 1}};
  if (sys4(SYS_rt_sigaction, SIGUSR1, 0, &old, 8) != 0 || old.handler != 0) bad |= 4;  // caught signals reset
  if (sys2(SYS_fcntl64, parse(argv[3]), 1 /* F_GETFD */) != -9) bad |= 8;              // O_CLOEXEC closed
  if (sys2(SYS_fcntl64, parse(argv[4]), 1) < 0) bad |= 16;                             // the other one kept
  if (gs_reg() != 0) bad |= 32;                                                        // TLS cleared by exec
  sys1(252, bad ? 100 + bad : 42);
}

static void num(char* out, uint32_t v) {
  char tmp[12];
  int n = 0;
  do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while (v);
  while (n) *out++ = tmp[--n];
  *out = 0;
}

static void signals(uint32_t pid) {
  check_eq("rt_sigaction with sigsetsize 4 is EINVAL", sys4(SYS_rt_sigaction, SIGUSR1, 0, 0, 4), -22);
  check_eq("rt_sigaction with a bad pointer is EFAULT", sys4(SYS_rt_sigaction, SIGUSR1, 8, 0, 8), -14);
  check_eq("install a plain handler", set_action(SIGUSR1, (void*)on_plain, SA_RESTORER, restorer_old), 0);
  struct sigaction32 old;
  check_eq("read the action back", sys4(SYS_rt_sigaction, SIGUSR1, 0, &old, 8), 0);
  check("handler, flags and restorer round trip",
        old.handler == (uint32_t)on_plain && old.flags == SA_RESTORER && old.restorer == (uint32_t)restorer_old);

  uint32_t xmm = 0x0ddba11, xmm_after = 0;
  double x87_after = 0;
  __asm__ volatile("movd %0, %%xmm7\n\tfldpi" : : "r"(xmm));
  uint32_t changed = kill_checking_registers(pid, SIGUSR1);
  __asm__ volatile("movd %%xmm7, %0\n\tfstpl %1" : "=r"(xmm_after), "=m"(x87_after));
  check_eq("registers and CF survive a plain handler (sigreturn)", (int32_t)changed, 0);
  check("the handler ran once with its signal number", hits == 1 && last_sig == SIGUSR1);
  check("%gs reads the TLS block inside the handler", handler_gs_ok);
  check("%gs and its selector survive the signal", gs_reg() == tls_selector && read_gs() == 0x715c0de1u);
  check("XMM and x87 registers survive the signal", xmm_after == xmm && x87_after > 3.14159 && x87_after < 3.14160);

  set_action(SIGUSR1, (void*)on_info, SA_SIGINFO | SA_RESTORER, restorer_rt);
  hits = 0;
  changed = kill_checking_registers(pid, SIGUSR1);
  check_eq("registers survive an SA_SIGINFO handler (rt_sigreturn)", (int32_t)changed, 0);
  check("siginfo and ucontext are the i386 ones", hits == 1 && frame_ok);

  // Without SA_RESTORER the return goes through the code in the frame.
  set_action(SIGUSR1, (void*)on_plain, 0, 0);
  hits = 0;
  check_eq("a handler without SA_RESTORER returns", sys2(SYS_kill, pid, SIGUSR1), 0);
  check("it ran", hits == 1);

  set_action(SIGUSR1, (void*)on_entry, SA_RESTORER, restorer_old);
  sys2(SYS_kill, pid, SIGUSR1);
  check_eq("esp + 4 is 16-byte aligned at handler entry", (int32_t)((entry_sp_raw + 4) & 15), 0);

  set_action(SIGSEGV, (void*)on_segv, SA_SIGINFO | SA_RESTORER, restorer_rt);
  hits = 0;
  uint32_t ax, bx = 0;
  __asm__ volatile("xorl %%ecx, %%ecx\n\tmovl (%%ecx), %%eax" : "=a"(ax), "+b"(bx) : : "ecx", "memory");
  check("a SIGSEGV handler moved eip and set registers", hits == 1 && ax == 0x600d && bx == 0x1234abcd);
  check("the fault frame has si_addr, trapno and ecx", frame_ok);

  // blocked, pending, delivered on unblock
  set_action(SIGUSR2, (void*)on_plain, SA_RESTORER, restorer_old);
  uint32_t set[2] = {1u << (SIGUSR2 - 1), 0}, prev[2] = {~0u, ~0u}, pend[2] = {0, 0};
  check_eq("block SIGUSR2", sys4(SYS_rt_sigprocmask, 0, set, prev, 8), 0);
  hits = 0;
  sys2(SYS_kill, pid, SIGUSR2);
  sys2(SYS_rt_sigpending, pend, 8);
  check("a blocked signal stays pending", hits == 0 && (pend[0] & set[0]) && prev[1] == 0);
  sys4(SYS_rt_sigprocmask, 1, set, 0, 8);
  check("unblocking delivers it", hits == 1 && last_sig == SIGUSR2);

  struct { uint32_t sp; int32_t flags; uint32_t size; } ss = {(uint32_t)alt_stack, 0, sizeof alt_stack}, os;
  check_eq("sigaltstack with the i386 stack_t", sys2(SYS_sigaltstack, &ss, 0), 0);
  check_eq("read it back", sys2(SYS_sigaltstack, 0, &os), 0);
  check("it reads back unchanged", os.sp == ss.sp && os.size == ss.size && os.flags == 0);
  set_action(SIGUSR2, (void*)on_plain, SA_RESTORER | SA_ONSTACK, restorer_old);
  on_alt = 0;
  sys3(SYS_tgkill, pid, pid, SIGUSR2);
  check("SA_ONSTACK runs on the alternate stack (tgkill)", on_alt);
  check_eq("kill of a missing process is ESRCH", sys2(SYS_kill, 999999, SIGUSR1), -3);
}

static void processes(uint32_t pid) {
  int32_t fds[2] = {-1, -1};
  check_eq("waitpid with no children is ECHILD", sys3(SYS_waitpid, -1, 0, 0), -10);
  check_eq("pipe with a bad pointer is EFAULT", sys1(SYS_pipe, 8), -14);
  check_eq("pipe", sys1(SYS_pipe, fds), 0);

  set_action(SIGCHLD, (void*)on_chld, SA_SIGINFO | SA_RESTORER | SA_RESTART, restorer_rt);
  chld_hits = 0;
  handler_gs_ok = 0;
  int32_t child = sys0(SYS_fork);
  if (child == 0) {
    char msg[8] = "from-ch";
    int ok = gs_reg() == tls_selector && read_gs() == 0x715c0de1u && (uint32_t)sys0(SYS_getppid) == pid;
    sys3(SYS_write_, fds[1], msg, sizeof msg);
    sys1(252, ok ? 5 : 6);
  }
  check("fork returns the child pid", child > 0);
  check("%gs survives fork in the parent", gs_reg() == tls_selector && read_gs() == 0x715c0de1u);
  char got[8] = {0};
  sys1(SYS_close, fds[1]);
  int32_t n = sys3(SYS_read, fds[0], got, sizeof got);
  check("the pipe carries the child's bytes", n == 8 && str_eq(got, "from-ch"));
  check_eq("then end of file", sys3(SYS_read, fds[0], got, sizeof got), 0);
  sys1(SYS_close, fds[0]);
  struct { int32_t status; int32_t guard; } st = {-1, 0x5a5a5a5a};
  struct { int32_t ru[18]; uint32_t guard; } ru;
  ru.guard = 0xfeedf00d;
  check_eq("wait4 returns the child", sys4(SYS_wait4, child, &st.status, 0, &ru), child);
  check("the child exited 5: %gs and getppid were right there", st.status == 5 << 8 && st.guard == 0x5a5a5a5a);
  check("wait4 writes the 72-byte i386 rusage only", ru.guard == 0xfeedf00d);
  check("SIGCHLD ran with CLD_EXITED, the pid and the status",
        chld_hits == 1 && chld_code == 1 && chld_pid == child && chld_status == 5 && handler_gs_ok);

  // vfork and clone with a new TLS segment and stack
  volatile uint32_t shared = 0;
  child = vfork_probe(&shared);
  check("vfork: the parent sees the child's write", child > 0 && shared == 0xfeedface);
  int32_t status = 0;
  check("waitpid after vfork", sys3(SYS_waitpid, child, &status, 0) == child && status == 3 << 8);

  static volatile uint32_t child_tls[4] = {0x2222beef, 0, 0, 0}, out[2];
  static uint8_t child_stack[8192] __attribute__((aligned(16)));
  struct user_desc d = {tls_selector >> 3, (uint32_t)child_tls, 0xfffff, 0x51};
  child = clone_tls_probe(child_stack + sizeof child_stack, &d, out);
  check("clone with CLONE_SETTLS returns a pid", child > 0);
  check("the child got the new %gs base and the new stack",
        out[0] == 0x2222beef && out[1] == (uint32_t)child_stack + sizeof child_stack);
  check("the parent keeps its own %gs", read_gs() == 0x715c0de1u);
  sys3(SYS_waitpid, child, &status, 0);
  struct user_desc bad = d;
  bad.entry_number = 99;
  check_eq("clone with a bad user_desc is EINVAL", clone_tls_probe(child_stack + sizeof child_stack, &bad, out), -22);

  // execve 32 -> 32
  int32_t keep[2], gone[2];
  sys1(SYS_pipe, keep);
  sys2(SYS_pipe2, gone, O_CLOEXEC);
  child = sys0(SYS_fork);
  if (child == 0) {
    static char path[] = "/bin/w55_proc32", a0[] = "w55-child", a1[] = "child", a2[] = "two words", e0[] = "KEY=value";
    static char closed[12], open[12];
    num(closed, (uint32_t)gone[0]);
    num(open, (uint32_t)keep[0]);
    uint32_t argv[] = {(uint32_t)a0, (uint32_t)a1, (uint32_t)a2, (uint32_t)closed, (uint32_t)open, 0};
    uint32_t envp[] = {(uint32_t)e0, 0};
    if (sys3(SYS_execve, path, 8, envp) != -14) sys1(252, 1);
    sys3(SYS_execve, path, argv, envp);
    sys1(252, 2);
  }
  status = 0;
  int32_t r = sys3(SYS_waitpid, child, &status, 0);
  check("waitpid returns the execve'd child", r == child);
  check_eq("execve passed argv and envp, reset handlers and closed O_CLOEXEC", status >> 8, 42);
}

static void misc(uint32_t pid) {
  check_eq("gettid of the main thread is the pid", sys0(224), (int32_t)pid);
  uint8_t rnd[34] = {0};
  rnd[32] = 0x5a;
  int any = 0;
  check_eq("getrandom fills the buffer", sys3(355, rnd, 32, 0), 32);
  for (int i = 0; i < 32; i++) any |= rnd[i];
  check("and nothing past it", any != 0 && rnd[32] == 0x5a);
  struct { uint32_t cur, max, guard; } rl = {0, 0, 0xfeedf00d};
  check_eq("ugetrlimit(RLIMIT_STACK)", sys2(191, 3, &rl), 0);
  check("writes two 32-bit words", rl.cur != 0 && rl.guard == 0xfeedf00d);
  uint64_t rl64[2] = {0, 0};
  check_eq("prlimit64(RLIMIT_STACK)", sys4(340, 0, 3, 0, rl64), 0);
  check("agrees with ugetrlimit", rl64[0] == rl.cur || (rl.cur == 0xffffffffu && rl64[0] > 0xffffffffu));
  check_eq("faccessat of the test itself", sys3(307, -100, "/bin/w55_proc32", 4), 0);
  check_eq("faccessat of a missing file", sys3(307, -100, "/bin/no-such-file", 0), -2);
  check_eq("readlinkat of a regular file is EINVAL", sys4(305, -100, "/bin/w55_proc32", rnd, 32), -22);
}

__attribute__((used)) static void cmain(uint32_t* sp) {
  int argc = (int)sp[0];
  char** argv = (char**)(sp + 1);
  char** envp = argv + argc + 1;
  if (argc > 1 && str_eq(argv[1], "child")) child_main(argc, argv, envp);
  put("w55_proc32: stage 1c processes and signals through int $0x80\n");
  uint32_t pid = (uint32_t)sys0(SYS_getpid);
  check("set_thread_area and %gs", setup_tls());
  signals(pid);
  processes(pid);
  misc(pid);
  finish("w55_proc32");
}

__asm__(".text\n.globl _start\n_start:\n  movl %esp, %eax\n  andl $-16, %esp\n  subl $12, %esp\n  pushl %eax\n  call cmain\n");
