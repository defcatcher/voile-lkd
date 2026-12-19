// Witness: waitid, rt_sigtimedwait, sysinfo, statfs64/fstatfs64, utimensat, timerfd, the old signal calls, socket
// ioctls and sched_getaffinity through int $0x80. Every output buffer is filled with a pattern first: the bytes past
// the i386 structure (and those Linux does not write inside it) must keep it. Layouts and numbers: Linux v6.12.
#include "rt32.h"

#define SYS_read 3
#define SYS_write_ 4
#define SYS_close 6
#define SYS_open 5
#define SYS_unlink 10
#define SYS_fork 2
#define SYS_waitpid 7
#define SYS_getpid 20
#define SYS_kill 37
#define SYS_signal 48
#define SYS_ioctl 54
#define SYS_getuid32 199
#define SYS_sigaction 67
#define SYS_sigsuspend 72
#define SYS_sigpending 73
#define SYS_sysinfo 116
#define SYS_sigprocmask 126
#define SYS_rt_sigaction 174
#define SYS_rt_sigprocmask 175
#define SYS_rt_sigtimedwait 177
#define SYS_stat64 195
#define SYS_fcntl64 221
#define SYS_sched_getaffinity 242
#define SYS_statfs64 268
#define SYS_fstatfs64 269
#define SYS_waitid 284
#define SYS_utimensat 320
#define SYS_timerfd_create 322
#define SYS_timerfd_settime 325
#define SYS_timerfd_gettime 326
#define SYS_socket 359
#define SYS_socketpair 360
#define SYS_timerfd_gettime64 410
#define SYS_timerfd_settime64 411
#define SYS_utimensat_time64 412
#define SYS_rt_sigtimedwait64 421

#define EPERM_ 1
#define EINTR_ 4
#define EBADF_ 9
#define ECHILD_ 10
#define EAGAIN_ 11
#define EFAULT_ 14
#define ENODEV_ 19
#define EINVAL_ 22

#define SIGKILL 9
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGCHLD 17
#define SA_SIGINFO 4u
#define SA_RESTORER 0x04000000u
#define BIT(s) (1u << ((s) - 1))

void restorer_rt(void);
void restorer_old(void);
__asm__(".text\n"
        ".globl restorer_rt\nrestorer_rt:\n  movl $173, %eax\n  int $0x80\n"
        ".globl restorer_old\nrestorer_old:\n  popl %eax\n  movl $119, %eax\n  int $0x80\n");

static uint8_t buf[512] __attribute__((aligned(16)));
static uint8_t buf2[512] __attribute__((aligned(16)));

static void paint(void* p, uint32_t n) {
  for (uint32_t i = 0; i < n; i++) ((volatile uint8_t*)p)[i] = 0xab;
}
// Bytes [from, to) still hold the pattern.
static int painted(const void* p, uint32_t from, uint32_t to) {
  for (uint32_t i = from; i < to; i++)
    if (((const volatile uint8_t*)p)[i] != 0xab) return 0;
  return 1;
}
static uint32_t u32(const void* p, uint32_t off) { return *(const uint32_t*)((const uint8_t*)p + off); }
static uint64_t u64(const void* p, uint32_t off) { return u32(p, off) | (uint64_t)u32(p, off + 4) << 32; }
static void set32(void* p, uint32_t off, uint32_t v) { *(uint32_t*)((uint8_t*)p + off) = v; }
static int str_eq(const char* a, const char* b) {
  while (*a && *a == *b) a++, b++;
  return *a == *b;
}

static volatile int hits, last_sig, info_ok;
static void on_plain(int sig) { hits++; last_sig = sig; }
static void on_info(int sig, const uint32_t* info, void* uc) {
  (void)uc;
  hits++;
  info_ok = info[0] == (uint32_t)sig;
}

static void t_waitid(void) {
  paint(buf, sizeof buf);
  paint(buf2, sizeof buf2);
  check_eq("waitid with no child is ECHILD", sys5(SYS_waitid, 0, 0, buf, 4, 0), -ECHILD_);
  check_eq("waitid without WEXITED/WSTOPPED/WCONTINUED is EINVAL", sys5(SYS_waitid, 0, 0, buf, 1, 0), -EINVAL_);
  int32_t fds[2];
  sys1(42 /* pipe */, fds);
  int32_t child = sys0(SYS_fork);
  if (child == 0) {
    char c;
    sys3(SYS_read, fds[0], &c, 1);
    sys1(252, 7);
  }
  paint(buf, sizeof buf);
  check_eq("waitid WNOHANG with a running child", sys5(SYS_waitid, 1, child, buf, 4 | 1, buf2), 0);
  check("it zeroes signo, errno, code, pid, uid, status and no more",
        !u32(buf, 0) && !u32(buf, 4) && !u32(buf, 8) && !u32(buf, 12) && !u32(buf, 16) && !u32(buf, 20) &&
            painted(buf, 24, 160) && painted(buf2, 0, 96));
  sys3(SYS_write_, fds[1], "x", 1);
  paint(buf, sizeof buf);
  check_eq("waitid reaps the child", sys5(SYS_waitid, 1, child, buf, 4, buf2), 0);
  check("compat siginfo: SIGCHLD, CLD_EXITED, pid, uid, status 7",
        u32(buf, 0) == SIGCHLD && u32(buf, 4) == 0 && u32(buf, 8) == 1 && u32(buf, 12) == (uint32_t)child &&
            u32(buf, 16) == (uint32_t)sys0(SYS_getuid32) && u32(buf, 20) == 7);
  check("siginfo bytes past status are untouched", painted(buf, 24, 160));
  check("rusage is the 72-byte i386 one", u32(buf2, 4) < 1000000 && u32(buf2, 12) < 1000000 && painted(buf2, 72, 160));
  check_eq("waitid with no child and a bad pointer is ECHILD", sys5(SYS_waitid, 0, 0, 8, 4, 0), -ECHILD_);
  sys1(SYS_close, fds[0]);
  sys1(SYS_close, fds[1]);
}

static void t_sigtimedwait(uint32_t pid) {
  uint32_t set[2] = {BIT(SIGUSR1), 0};
  sys4(SYS_rt_sigprocmask, 0, set, 0, 8);
  int32_t zero32[2] = {0, 0};
  int32_t bad32[2] = {0, 1000000000};
  uint32_t zero64[4] = {0, 0, 0, 0x12345678}; // the upper half of tv_nsec is padding for a compat call
  check_eq("rt_sigtimedwait with sigsetsize 4 is EINVAL", sys4(SYS_rt_sigtimedwait, set, 0, zero32, 4), -EINVAL_);
  check_eq("nothing pending: EAGAIN", sys4(SYS_rt_sigtimedwait, set, 0, zero32, 8), -EAGAIN_);
  check_eq("tv_nsec out of range: EINVAL", sys4(SYS_rt_sigtimedwait, set, 0, bad32, 8), -EINVAL_);
  check_eq("time64 ignores the upper half of tv_nsec", sys4(SYS_rt_sigtimedwait64, set, 0, zero64, 8), -EAGAIN_);
  for (int time64 = 0; time64 < 2; time64++) {
    sys2(SYS_kill, pid, SIGUSR1);
    paint(buf, sizeof buf);
    int32_t r = time64 ? sys4(SYS_rt_sigtimedwait64, set, buf, zero64, 8) : sys4(SYS_rt_sigtimedwait, set, buf, zero32, 8);
    check_eq(time64 ? "rt_sigtimedwait_time64 takes SIGUSR1" : "rt_sigtimedwait takes SIGUSR1", r, SIGUSR1);
    int zeros = 1;
    for (int i = 20; i < 128; i++) zeros &= buf[i] == 0;
    check("compat siginfo: signo, SI_USER, pid, uid, the rest of 128 bytes zero",
          u32(buf, 0) == SIGUSR1 && u32(buf, 8) == 0 && u32(buf, 12) == pid && u32(buf, 16) == (uint32_t)sys0(SYS_getuid32) &&
              zeros && painted(buf, 128, 200));
  }
  sys2(SYS_kill, pid, SIGUSR1);
  check_eq("a bad siginfo pointer is EFAULT", sys4(SYS_rt_sigtimedwait, set, 8, zero32, 8), -EFAULT_);
  sys4(SYS_rt_sigprocmask, 1, set, 0, 8);
}

static void t_sysinfo_statfs(void) {
  paint(buf, sizeof buf);
  check_eq("sysinfo", sys1(SYS_sysinfo, buf), 0);
  const uint32_t unit = u32(buf, 52);
  check("i386 sysinfo: uptime, totalram in mem_unit, procs, 64 bytes",
        u32(buf, 0) > 0 && (unit == 1 || unit == 4096) && (uint64_t)u32(buf, 16) * unit >= (1u << 30) &&
            u32(buf, 20) <= u32(buf, 16) && *(const uint16_t*)(buf + 40) >= 1 && painted(buf, 64, 128));
  check_eq("sysinfo with a bad pointer is EFAULT", sys1(SYS_sysinfo, 8), -EFAULT_);

  paint(buf, sizeof buf);
  check_eq("statfs64 of /bin", sys3(SYS_statfs64, "/bin", 84, buf), 0);
  check("i386 statfs64: bsize, blocks >= bfree >= bavail, namelen, spare, 84 bytes",
        u32(buf, 4) >= 512 && u64(buf, 8) >= u64(buf, 16) && u64(buf, 16) >= u64(buf, 24) && u64(buf, 8) != 0 &&
            u32(buf, 56) >= 255 && u32(buf, 68) == 0 && u32(buf, 80) == 0 && painted(buf, 84, 128));
  check_eq("statfs64 with size 88 is EINVAL", sys3(SYS_statfs64, "/bin", 88, buf), -EINVAL_);
  check_eq("statfs64 of a missing path is ENOENT", sys3(SYS_statfs64, "/bin/none", 84, buf), -2);
  check_eq("statfs64 with a bad buffer is EFAULT", sys3(SYS_statfs64, "/bin", 84, 8), -EFAULT_);
  int32_t fd = sys3(SYS_open, "/bin/w62_gaps32", 0, 0);
  paint(buf2, sizeof buf2);
  check_eq("fstatfs64", sys3(SYS_fstatfs64, fd, 84, buf2), 0);
  check("it agrees with statfs64", u32(buf2, 0) == u32(buf, 0) && u64(buf2, 8) == u64(buf, 8) && painted(buf2, 84, 128));
  check_eq("fstatfs64 with size 0 is EINVAL", sys3(SYS_fstatfs64, fd, 0, buf2), -EINVAL_);
  sys1(SYS_close, fd);
  check_eq("fstatfs64 of a closed descriptor is EBADF", sys3(SYS_fstatfs64, fd, 84, buf2), -EBADF_);
}

static int stat_times(const char* path, uint32_t atime, uint32_t ansec, uint32_t mtime, uint32_t mnsec) {
  if (sys2(SYS_stat64, path, buf2) != 0) return 0;
  return u32(buf2, 64) == atime && u32(buf2, 68) == ansec && u32(buf2, 72) == mtime && u32(buf2, 76) == mnsec;
}

static void t_utimensat(void) {
  static const char path[] = "/bin/w62_tmp";
  int32_t fd = sys3(SYS_open, path, 0x42 /* O_CREAT|O_RDWR */, 0644);
  check("a file to set times on", fd >= 0);
  int32_t ts32[5] = {1000000, 5000, 2000000, 7000, -1};
  check_eq("utimensat with old_timespec32", sys4(SYS_utimensat, -100, path, ts32, 0), 0);
  check("both times are set", stat_times(path, 1000000, 5000, 2000000, 7000));
  uint32_t ts64[9] = {3000000, 0, 9000, 0xffffffff, 4000000, 0, 11000, 0x55555555, 0};
  check_eq("utimensat_time64 ignores the upper half of tv_nsec", sys4(SYS_utimensat_time64, -100, path, ts64, 0), 0);
  check("both times are set", stat_times(path, 3000000, 9000, 4000000, 11000));
  ts64[2] = (1u << 30) - 2; // UTIME_OMIT
  ts64[4] = 5000000;
  check_eq("UTIME_OMIT", sys4(SYS_utimensat_time64, -100, path, ts64, 0), 0);
  check("atime stays, mtime changes", stat_times(path, 3000000, 9000, 5000000, 11000));
  check_eq("by descriptor with a null path", sys4(SYS_utimensat, fd, 0, ts32, 0), 0);
  check("the times are set", stat_times(path, 1000000, 5000, 2000000, 7000));
  ts32[1] = 1000000000;
  check_eq("tv_nsec out of range: EINVAL", sys4(SYS_utimensat, -100, path, ts32, 0), -EINVAL_);
  check_eq("a bad times pointer is EFAULT", sys4(SYS_utimensat, -100, path, 8, 0), -EFAULT_);
  sys1(SYS_close, fd);
  sys1(SYS_unlink, path);
}

static void t_timerfd(void) {
  int32_t fd = sys2(SYS_timerfd_create, 1 /* CLOCK_MONOTONIC */, 0);
  check("timerfd_create", fd >= 0);
  int32_t its[4] = {100, 0, 200, 0}; // interval 100 s, value 200 s
  paint(buf, sizeof buf);
  check_eq("timerfd_settime32 on a disarmed timer", sys4(SYS_timerfd_settime, fd, 0, its, buf), 0);
  check("old value is 16 zero bytes", !u32(buf, 0) && !u32(buf, 4) && !u32(buf, 8) && !u32(buf, 12) && painted(buf, 16, 64));
  paint(buf, sizeof buf);
  check_eq("timerfd_gettime32", sys2(SYS_timerfd_gettime, fd, buf), 0);
  check("interval 100 s, value just under 200 s, 16 bytes",
        u32(buf, 0) == 100 && u32(buf, 4) == 0 && u32(buf, 8) >= 198 && u32(buf, 8) <= 200 && u32(buf, 12) < 1000000000 &&
            painted(buf, 16, 64));
  paint(buf, sizeof buf);
  check_eq("timerfd_gettime64", sys2(SYS_timerfd_gettime64, fd, buf), 0);
  check("the same in 32 bytes", u64(buf, 0) == 100 && u64(buf, 16) >= 198 && u64(buf, 16) <= 200 && painted(buf, 32, 64));
  // 20 ms once; the upper halves of tv_nsec are padding
  uint32_t its64[8] = {0, 0, 0, 0xffffffff, 0, 0, 20000000, 0x77777777};
  paint(buf, sizeof buf);
  check_eq("timerfd_settime64", sys4(SYS_timerfd_settime64, fd, 0, its64, buf), 0);
  check("old value in 32 bytes", u64(buf, 0) == 100 && u64(buf, 16) >= 198 && painted(buf, 32, 64));
  paint(buf, sizeof buf);
  check_eq("read waits for the expiration", sys3(SYS_read, fd, buf, 8), 8);
  check("one expiration", u64(buf, 0) == 1 && painted(buf, 8, 32));
  its[1] = -1;
  check_eq("a negative tv_nsec is EINVAL", sys4(SYS_timerfd_settime, fd, 0, its, 0), -EINVAL_);
  check_eq("a bad pointer is EFAULT", sys4(SYS_timerfd_settime, fd, 0, 8, 0), -EFAULT_);
  sys1(SYS_close, fd);
  check_eq("timerfd_gettime of a closed descriptor is EBADF", sys2(SYS_timerfd_gettime, fd, buf), -EBADF_);
}

// struct compat_old_sigaction: handler, mask, flags, restorer.
static int old_action(int sig, void* handler, uint32_t mask, uint32_t flags, void* restorer, void* old) {
  uint32_t act[4] = {(uint32_t)handler, mask, flags, (uint32_t)restorer};
  return sys3(SYS_sigaction, sig, handler == (void*)-1 ? 0 : act, old);
}

static void t_old_signals(uint32_t pid) {
  check_eq("sigaction: install", old_action(SIGUSR1, (void*)on_plain, BIT(SIGUSR2), SA_RESTORER, restorer_old, 0), 0);
  paint(buf, sizeof buf);
  check_eq("sigaction: read back", old_action(SIGUSR1, (void*)-1, 0, 0, 0, buf), 0);
  check("handler, mask, flags, restorer in 16 bytes", u32(buf, 0) == (uint32_t)on_plain && u32(buf, 4) == BIT(SIGUSR2) &&
                                                           u32(buf, 8) == SA_RESTORER && u32(buf, 12) == (uint32_t)restorer_old &&
                                                           painted(buf, 16, 64));
  hits = 0;
  sys2(SYS_kill, pid, SIGUSR1);
  check("the handler runs and returns through sigreturn", hits == 1 && last_sig == SIGUSR1);
  check_eq("without SA_RESTORER", old_action(SIGUSR1, (void*)on_plain, 0, 0, 0, 0), 0);
  sys2(SYS_kill, pid, SIGUSR1);
  check("it returns too", hits == 2);
  old_action(SIGUSR1, (void*)on_info, 0, SA_SIGINFO | SA_RESTORER, restorer_rt, 0);
  sys2(SYS_kill, pid, SIGUSR1);
  check("SA_SIGINFO gets the rt frame", hits == 3 && info_ok);
  check_eq("sigaction of SIGKILL is EINVAL", old_action(SIGKILL, (void*)on_plain, 0, 0, 0, 0), -EINVAL_);
  check_eq("a bad act pointer is EFAULT", sys3(SYS_sigaction, SIGUSR1, 8, 0), -EFAULT_);

  old_action(SIGUSR2, (void*)0, 0, 0, 0, 0);
  check_eq("signal returns the old handler", sys2(SYS_signal, SIGUSR2, on_plain), 0);
  check_eq("and again", sys2(SYS_signal, SIGUSR2, on_plain), (int32_t)(uint32_t)on_plain);
  hits = 0;
  sys2(SYS_kill, pid, SIGUSR2);
  paint(buf, sizeof buf);
  old_action(SIGUSR2, (void*)-1, 0, 0, 0, buf);
  check("its handler runs once: SA_RESETHAND|SA_NODEFER",
        hits == 1 && u32(buf, 0) == 0 && (u32(buf, 8) & 0xc0000000u) == 0xc0000000u);
  check_eq("signal of SIGKILL is EINVAL", sys2(SYS_signal, SIGKILL, on_plain), -EINVAL_);

  // sigprocmask: one word; the signals above 32 stay blocked through SIG_SETMASK
  uint32_t high[2] = {0, BIT(2)}, word = BIT(SIGUSR1), now[2] = {0, 0};
  sys4(SYS_rt_sigprocmask, 0, high, 0, 8);
  paint(buf, sizeof buf);
  check_eq("sigprocmask SIG_BLOCK", sys3(SYS_sigprocmask, 0, &word, buf), 0);
  check("the old set is 4 bytes", !(u32(buf, 0) & BIT(SIGUSR1)) && painted(buf, 4, 32));
  paint(buf, sizeof buf);
  check_eq("sigpending", sys1(SYS_sigpending, buf), 0);
  check("nothing pending, 4 bytes", u32(buf, 0) == 0 && painted(buf, 4, 32));
  old_action(SIGUSR1, (void*)on_plain, 0, SA_RESTORER, restorer_old, 0);
  hits = 0;
  sys2(SYS_kill, pid, SIGUSR1);
  paint(buf, sizeof buf);
  sys1(SYS_sigpending, buf);
  check("the blocked signal is pending", hits == 0 && u32(buf, 0) == BIT(SIGUSR1) && painted(buf, 4, 32));
  check_eq("sigsuspend with an empty mask returns EINTR", sys3(SYS_sigsuspend, 0, 0, 0), -EINTR_);
  sys4(SYS_rt_sigprocmask, 0, 0, now, 8);
  check("the handler ran and the mask came back", hits == 1 && (now[0] & BIT(SIGUSR1)) && now[1] == BIT(2));
  uint32_t none = 0;
  check_eq("sigprocmask SIG_SETMASK", sys3(SYS_sigprocmask, 2, &none, 0), 0);
  sys4(SYS_rt_sigprocmask, 0, 0, now, 8);
  check("the high word is untouched", now[0] == 0 && now[1] == BIT(2));
  check_eq("a bad how is EINVAL", sys3(SYS_sigprocmask, 9, &none, 0), -EINVAL_);
  sys4(SYS_rt_sigprocmask, 1, high, 0, 8);
}

// struct compat_ifreq is 32 bytes: name[16] and a 16-byte union.
static int ifreq_call(int fd, uint32_t cmd, const char* name, int32_t ival) {
  paint(buf, sizeof buf);
  int i = 0;
  for (; name[i]; i++) buf[i] = (uint8_t)name[i];
  for (; i < 16; i++) buf[i] = 0;
  set32(buf, 16, (uint32_t)ival);
  return sys3(SYS_ioctl, fd, cmd, buf);
}

static void t_ioctls(void) {
  int32_t s = sys3(SYS_socket, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
  check("socket", s >= 0);
  uint32_t ifc[3] = {0, 0, 0xabababab};
  check_eq("SIOCGIFCONF asks for the size", sys3(SYS_ioctl, s, 0x8912, ifc), 0);
  check("a multiple of 32, 8-byte ifconf", ifc[0] >= 32 && ifc[0] % 32 == 0 && ifc[2] == 0xabababab);
  paint(buf2, sizeof buf2);
  ifc[0] = 64;
  ifc[1] = (uint32_t)buf2;
  check_eq("SIOCGIFCONF fills the buffer", sys3(SYS_ioctl, s, 0x8912, ifc), 0);
  check("the first entry is lo 127.0.0.1", str_eq((char*)buf2, "lo") && buf2[16] == 2 && u32(buf2, 20) == 0x0100007f);
  check("nothing past the length returned", ifc[0] <= 64 && ifc[0] % 32 == 0 && painted(buf2, ifc[0], 200));

  check_eq("SIOCGIFFLAGS lo", ifreq_call(s, 0x8913, "lo", 0), 0);
  check("IFF_UP and IFF_LOOPBACK, 32 bytes", (u32(buf, 16) & 9) == 9 && painted(buf, 32, 64));
  check_eq("SIOCGIFADDR lo", ifreq_call(s, 0x8915, "lo", 0), 0);
  check("127.0.0.1", u32(buf, 20) == 0x0100007f && painted(buf, 32, 64));
  check_eq("SIOCGIFNETMASK lo", ifreq_call(s, 0x891b, "lo", 0), 0);
  check("255.0.0.0", u32(buf, 20) == 0x000000ff && painted(buf, 32, 64));
  check_eq("SIOCGIFMTU lo", ifreq_call(s, 0x8921, "lo", 0), 0);
  check("a loopback MTU", u32(buf, 16) >= 1500 && painted(buf, 32, 64));
  check_eq("SIOCGIFHWADDR lo", ifreq_call(s, 0x8927, "lo", 0), 0);
  check("ARPHRD_LOOPBACK", *(const uint16_t*)(buf + 16) == 772 && painted(buf, 32, 64));
  check_eq("SIOCGIFINDEX lo", ifreq_call(s, 0x8933, "lo", 0), 0);
  check("index 1", u32(buf, 16) == 1 && painted(buf, 32, 64));
  check_eq("SIOCGIFNAME 1", ifreq_call(s, 0x8910, "", 1), 0);
  check("is lo", str_eq((char*)buf, "lo") && painted(buf, 32, 64));
  check_eq("an unknown interface is ENODEV", ifreq_call(s, 0x8913, "none0", 0), -ENODEV_);
  check_eq("SIOCSIFFLAGS is EPERM", ifreq_call(s, 0x8914, "lo", 0), -EPERM_);
  check_eq("a bad ifreq pointer is EFAULT", sys3(SYS_ioctl, s, 0x8913, 8), -EFAULT_);
  sys1(SYS_close, s);

  int32_t pair[2] = {-1, -1};
  sys4(SYS_socketpair, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, pair);
  sys3(SYS_write_, pair[0], "12345", 5);
  paint(buf, sizeof buf);
  check_eq("FIONREAD", sys3(SYS_ioctl, pair[1], 0x541b, buf), 0);
  check("5 bytes in an int", u32(buf, 0) == 5 && painted(buf, 4, 32));
  sys3(SYS_read, pair[1], buf, 5);
  int32_t on = 1;
  check_eq("FIONBIO", sys3(SYS_ioctl, pair[1], 0x5421, &on), 0);
  check_eq("the socket no longer blocks", sys3(SYS_read, pair[1], buf, 1), -EAGAIN_);
  check_eq("FIOCLEX", sys3(SYS_ioctl, pair[1], 0x5451, 0), 0);
  check_eq("sets FD_CLOEXEC", sys2(SYS_fcntl64, pair[1], 1), 1);
  sys1(SYS_close, pair[0]);
  sys1(SYS_close, pair[1]);
}

static void t_affinity(void) {
  paint(buf, sizeof buf);
  check_eq("sched_getaffinity with len 4 returns 4", sys3(SYS_sched_getaffinity, 0, 4, buf), 4);
  check("4 bytes written", u32(buf, 0) != 0 && painted(buf, 4, 64));
  paint(buf, sizeof buf);
  check_eq("len 8", sys3(SYS_sched_getaffinity, 0, 8, buf), 8);
  check("8 bytes written", u32(buf, 0) != 0 && painted(buf, 8, 64));
  paint(buf, sizeof buf);
  check_eq("len 128 returns the size of the mask", sys3(SYS_sched_getaffinity, 0, 128, buf), 8);
  check("and writes no more", painted(buf, 8, 160));
  check_eq("len 5 is EINVAL", sys3(SYS_sched_getaffinity, 0, 5, buf), -EINVAL_);
  check_eq("len 0 is EINVAL", sys3(SYS_sched_getaffinity, 0, 0, buf), -EINVAL_);
}

static void t_xattr(void) {
  static const char path[] = "/bin/w62_xattr";
  int32_t fd = sys3(SYS_open, path, 0x42 /* O_CREAT|O_RDWR */, 0644);
  check("a file for attributes", fd >= 0);
  check_eq("fchmod", sys2(94, fd, 0600), 0);
  paint(buf, sizeof buf);
  sys2(SYS_stat64, path, buf);
  check("the mode is set", (u32(buf, 16) & 0777) == 0600);
  check_eq("fchmod of a closed descriptor is EBADF", sys2(94, 999, 0600), -EBADF_);
  check_eq("fsetxattr", sys5(228, fd, "user.w62", "value", 5, 0), 0);
  paint(buf, sizeof buf);
  check_eq("fgetxattr returns the length", sys4(231, fd, "user.w62", buf, 64), 5);
  check("the value and no more", buf[0] == 'v' && buf[4] == 'e' && painted(buf, 5, 64));
  paint(buf, sizeof buf);
  check_eq("getxattr", sys4(229, path, "user.w62", buf, 64), 5);
  paint(buf, sizeof buf);
  check_eq("flistxattr", sys3(234, fd, buf, 64), 9);
  check("the name and no more", str_eq((char*)buf, "user.w62") && painted(buf, 9, 64));
  check_eq("fremovexattr", sys2(237, fd, "user.w62"), 0);
  check_eq("then ENODATA", sys4(231, fd, "user.w62", buf, 64), -61);
  check_eq("of a closed descriptor is EBADF", sys4(231, 999, "user.w62", buf, 64), -EBADF_);
  sys1(SYS_close, fd);
  sys1(SYS_unlink, path);
}

// ntsync: the structures have the same layout on i386 and x86-64.
static void t_ntsync(void) {
  int32_t dev = sys3(SYS_open, "/dev/ntsync", 2, 0);
  check("open /dev/ntsync", dev >= 0);
  uint32_t sem[2] = {1, 2}; // count, max
  int32_t s = sys3(SYS_ioctl, dev, 0x40084e80, sem);
  check("NTSYNC_IOC_CREATE_SEM", s >= 0);
  int32_t objs[1] = {s};
  uint32_t wait[10] = {0xffffffff, 0xffffffff /* no timeout */, (uint32_t)objs, 0, 1, 0xdead, 0, 123, 0, 0};
  check_eq("NTSYNC_IOC_WAIT_ANY takes it", sys3(SYS_ioctl, dev, 0xc0284e82, wait), 0);
  check_eq("index 0", (int32_t)wait[5], 0);
  paint(buf, sizeof buf);
  check_eq("NTSYNC_IOC_SEM_READ", sys3(SYS_ioctl, s, 0x80084e8b, buf), 0);
  check("count 0, max 2, 8 bytes", u32(buf, 0) == 0 && u32(buf, 4) == 2 && painted(buf, 8, 32));
  uint32_t n = 1;
  check_eq("NTSYNC_IOC_SEM_RELEASE", sys3(SYS_ioctl, s, 0xc0044e81, &n), 0);
  check_eq("previous count 0", (int32_t)n, 0);
  sys1(SYS_close, s);
  sys1(SYS_close, dev);
}

__attribute__((used)) static void cmain(void) {
  put("w62_gaps32: int $0x80 calls added after stage 2\n");
  uint32_t pid = (uint32_t)sys0(SYS_getpid);
  t_waitid();
  t_sigtimedwait(pid);
  t_sysinfo_statfs();
  t_utimensat();
  t_timerfd();
  t_old_signals(pid);
  t_ioctls();
  t_affinity();
  t_xattr();
  t_ntsync();
  finish("w62_gaps32");
}

__asm__(".text\n.globl _start\n_start:\n  andl $-16, %esp\n  call cmain\n");
