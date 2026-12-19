// Witness: stage 1b files and time through int $0x80 in a static 32-bit ELF.
// Checks the i386 structures (stat64, flock64, iovec32, 32/64-bit timespec, timeval), large sparse
// file offsets, open without O_LARGEFILE (EOVERFLOW), EFAULT and 4 GiB boundary errors, control bytes
// after structures, file and getdents64 contents, and no fd growth over 1000 open/close cycles.
#include <stddef.h>
#include <stdint.h>

#define SYS_read 3
#define SYS_write 4
#define SYS_open 5
#define SYS_close 6
#define SYS_unlink 10
#define SYS_time 13
#define SYS_lseek 19
#define SYS_access 33
#define SYS_dup 41
#define SYS_ioctl 54
#define SYS_dup2 63
#define SYS_gettimeofday 78
#define SYS_readlink 85
#define SYS_uname 122
#define SYS__llseek 140
#define SYS_readv 145
#define SYS_writev 146
#define SYS_nanosleep 162
#define SYS_pread64 180
#define SYS_pwrite64 181
#define SYS_getcwd 183
#define SYS_ftruncate64 194
#define SYS_stat64 195
#define SYS_lstat64 196
#define SYS_fstat64 197
#define SYS_getuid32 199
#define SYS_getgid32 200
#define SYS_geteuid32 201
#define SYS_getegid32 202
#define SYS_getdents64 220
#define SYS_fcntl64 221
#define SYS_exit_group 252
#define SYS_clock_gettime 265
#define SYS_openat 295
#define SYS_fstatat64 300
#define SYS_statx 383
#define SYS_clock_gettime64 403

#define LX_EINVAL 22
#define LX_EFAULT 14
#define LX_EBADF 9
#define LX_ENOTDIR 20
#define LX_ENOENT 2
#define LX_ERANGE 34
#define LX_ENOTTY 25
#define LX_EOVERFLOW 75

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_DIRECTORY 0200000
#define O_LARGEFILE 0100000
#define AT_FDCWD ((uint32_t)-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define R_OK 4
#define F_OK 0

#define F_GETFD 1
#define F_SETFD 2
#define F_GETFL 3
#define F_GETLK64 12
#define F_SETLK64 13
#define FD_CLOEXEC 1
#define F_RDLCK 0
#define F_WRLCK 1
#define F_UNLCK 2

#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define TCGETS 0x5401
#define TIOCGWINSZ 0x5413

struct stat64_32 {
  uint64_t st_dev;
  uint8_t pad0[4];
  uint32_t __st_ino;
  uint32_t st_mode, st_nlink, st_uid, st_gid;
  uint64_t st_rdev;
  uint8_t pad3[4];
  int64_t st_size;
  uint32_t st_blksize;
  uint64_t st_blocks;
  uint32_t atime_sec, atime_nsec, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
  uint64_t st_ino;
} __attribute__((packed));
_Static_assert(sizeof(struct stat64_32) == 96, "i386 stat64 size");
_Static_assert(offsetof(struct stat64_32, st_size) == 44, "i386 stat64 st_size");
_Static_assert(offsetof(struct stat64_32, st_blocks) == 56, "i386 stat64 st_blocks");
_Static_assert(offsetof(struct stat64_32, st_ino) == 88, "i386 stat64 st_ino");

struct flock64_32 {
  int16_t l_type, l_whence;
  int64_t l_start, l_len;
  int32_t l_pid;
} __attribute__((packed));
_Static_assert(sizeof(struct flock64_32) == 24, "i386 flock64 size");
_Static_assert(offsetof(struct flock64_32, l_start) == 4, "i386 flock64 l_start");
_Static_assert(offsetof(struct flock64_32, l_len) == 12, "i386 flock64 l_len");
_Static_assert(offsetof(struct flock64_32, l_pid) == 20, "i386 flock64 l_pid");

struct iovec32 {
  uint32_t iov_base, iov_len;
};
_Static_assert(sizeof(struct iovec32) == 8, "i386 iovec size");
_Static_assert(offsetof(struct iovec32, iov_len) == 4, "i386 iovec iov_len");

struct timespec32 {
  int32_t tv_sec, tv_nsec;
};
_Static_assert(sizeof(struct timespec32) == 8, "i386 timespec size");
_Static_assert(offsetof(struct timespec32, tv_nsec) == 4, "i386 timespec tv_nsec");

struct timespec64_32 {
  int64_t tv_sec, tv_nsec;
} __attribute__((packed));
_Static_assert(sizeof(struct timespec64_32) == 16, "i386 timespec64 size");
_Static_assert(offsetof(struct timespec64_32, tv_nsec) == 8, "i386 timespec64 tv_nsec");

struct timeval32 {
  int32_t tv_sec, tv_usec;
};
_Static_assert(sizeof(struct timeval32) == 8, "i386 timeval size");
_Static_assert(offsetof(struct timeval32, tv_usec) == 4, "i386 timeval tv_usec");

struct timezone32 {
  int32_t tz_minuteswest, tz_dsttime;
};
_Static_assert(sizeof(struct timezone32) == 8, "i386 timezone size");

struct statx32 {
  uint32_t stx_mask;
  uint32_t stx_blksize;
  uint64_t stx_attributes;
  uint32_t stx_nlink, stx_uid, stx_gid;
  uint16_t stx_mode, spare0;
  uint64_t stx_ino, stx_size, stx_blocks, stx_attributes_mask;
  struct { int64_t tv_sec; uint32_t tv_nsec; int32_t pad; } stx_atime, stx_btime, stx_ctime, stx_mtime;
  uint32_t stx_rdev_major, stx_rdev_minor, stx_dev_major, stx_dev_minor;
  uint64_t stx_mnt_id;
  uint32_t stx_dio_mem_align, stx_dio_offset_align;
  uint64_t stx_subvol;
  uint32_t stx_atomic_write_unit_min, stx_atomic_write_unit_max, stx_atomic_write_segments_max;
  uint32_t spare1;
  uint64_t spare3[9];
};
_Static_assert(sizeof(struct statx32) == 256, "i386 statx size");
_Static_assert(offsetof(struct statx32, stx_mtime) == 112, "i386 statx stx_mtime");
_Static_assert(offsetof(struct statx32, stx_subvol) == 160, "i386 statx stx_subvol");

struct dirent64_32 {
  uint64_t d_ino;
  int64_t d_off;
  uint16_t d_reclen;
  uint8_t d_type;
  char d_name[];
} __attribute__((packed));
_Static_assert(offsetof(struct dirent64_32, d_name) == 19, "i386 dirent64 d_name");

struct utsname32 {
  char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65];
};
_Static_assert(sizeof(struct utsname32) == 390, "i386 utsname size");

struct termios36 {
  uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
  uint8_t c_line, c_cc[19];
};
_Static_assert(sizeof(struct termios36) == 36, "i386 termios size");

struct winsize8 {
  uint16_t ws_row, ws_col, ws_xpixel, ws_ypixel;
};
_Static_assert(sizeof(struct winsize8) == 8, "i386 winsize size");

int32_t sys6_asm(uint32_t nr, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4, uint32_t a5);
__asm__(
  ".text\n"
  ".globl sys6_asm\n"
  "sys6_asm:\n"
  "  pushl %ebp\n"
  "  pushl %ebx\n"
  "  pushl %esi\n"
  "  pushl %edi\n"
  "  movl 20(%esp), %eax\n"
  "  movl 24(%esp), %ebx\n"
  "  movl 28(%esp), %ecx\n"
  "  movl 32(%esp), %edx\n"
  "  movl 36(%esp), %esi\n"
  "  movl 40(%esp), %edi\n"
  "  movl 44(%esp), %ebp\n"
  "  int $0x80\n"
  "  popl %edi\n"
  "  popl %esi\n"
  "  popl %ebx\n"
  "  popl %ebp\n"
  "  ret\n");

static int32_t sys0(uint32_t nr) { return sys6_asm(nr, 0, 0, 0, 0, 0, 0); }
static int32_t sys1(uint32_t nr, uint32_t a0) { return sys6_asm(nr, a0, 0, 0, 0, 0, 0); }
static int32_t sys2(uint32_t nr, uint32_t a0, uint32_t a1) { return sys6_asm(nr, a0, a1, 0, 0, 0, 0); }
static int32_t sys3(uint32_t nr, uint32_t a0, uint32_t a1, uint32_t a2) { return sys6_asm(nr, a0, a1, a2, 0, 0, 0); }
static int32_t sys4(uint32_t nr, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3) { return sys6_asm(nr, a0, a1, a2, a3, 0, 0); }
static int32_t sys5(uint32_t nr, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4) { return sys6_asm(nr, a0, a1, a2, a3, a4, 0); }
static int32_t sys6(uint32_t nr, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4, uint32_t a5) { return sys6_asm(nr, a0, a1, a2, a3, a4, a5); }

static uint32_t slen(const char* s) { uint32_t n = 0; while (s[n]) n++; return n; }
static int streq(const char* a, const char* b) {
  while (*a && *a == *b) { a++; b++; }
  return *a == *b;
}
static int memeq(const void* a, const void* b, uint32_t n) {
  const volatile unsigned char* x = (const volatile unsigned char*)a;
  const volatile unsigned char* y = (const volatile unsigned char*)b;
  for (uint32_t i = 0; i < n; i++) if (x[i] != y[i]) return 0;
  return 1;
}
static void puts_(const char* s) { sys3(SYS_write, 1, (uint32_t)(uintptr_t)s, slen(s)); }
static void put_dec(int32_t v) {
  char b[16];
  int i = 15;
  b[i] = 0;
  uint32_t u = v < 0 ? (uint32_t)(-v) : (uint32_t)v;
  if (!u) b[--i] = '0';
  while (u) { b[--i] = (char)('0' + (u % 10)); u /= 10; }
  if (v < 0) b[--i] = '-';
  sys3(SYS_write, 1, (uint32_t)(uintptr_t)(b + i), (uint32_t)(15 - i));
}
static void put_hex64(uint64_t v) {
  static const char h[] = "0123456789abcdef";
  char b[16];
  for (int i = 0; i < 16; i++) b[i] = h[(v >> (60 - 4 * i)) & 15];
  sys3(SYS_write, 1, (uint32_t)(uintptr_t)b, 16);
}

static int g_total, g_fail;
static void check(const char* what, int cond) {
  g_total++;
  if (cond) { puts_("ok   "); puts_(what); puts_("\n"); }
  else { g_fail++; puts_("FAIL "); puts_(what); puts_("\n"); }
}
static void check_eq(const char* what, int32_t got, int32_t want) {
  g_total++;
  if (got == want) { puts_("ok   "); puts_(what); puts_("\n"); }
  else {
    g_fail++;
    puts_("FAIL "); puts_(what); puts_(" got="); put_dec(got); puts_(" want="); put_dec(want); puts_("\n");
  }
}
static void check_eq64(const char* what, uint64_t got, uint64_t want) {
  g_total++;
  if (got == want) { puts_("ok   "); puts_(what); puts_("\n"); }
  else {
    g_fail++;
    puts_("FAIL "); puts_(what); puts_(" got=0x"); put_hex64(got); puts_(" want=0x"); put_hex64(want); puts_("\n");
  }
}
static int guard_ok(const volatile uint8_t* g, int n, uint8_t v) {
  for (int i = 0; i < n; i++) if (g[i] != v) return 0;
  return 1;
}
static void set_bytes(void* p, uint8_t v, uint32_t n) {
  volatile uint8_t* q = (volatile uint8_t*)p;
  for (uint32_t i = 0; i < n; i++) q[i] = v;
}

void* memset(void* d, int c, size_t n) { set_bytes(d, (uint8_t)c, (uint32_t)n); return d; }
void* memcpy(void* d, const void* s, size_t n) {
  volatile uint8_t* dd = (volatile uint8_t*)d;
  const volatile uint8_t* ss = (const volatile uint8_t*)s;
  for (size_t i = 0; i < n; i++) dd[i] = ss[i];
  return d;
}

static const char* const PathSparse = "/bin/w54_tmp_sparse";
static const char* const PathPlain = "/bin/w54_tmp_plain";
static const char* const PathSelf = "/bin/w54_files32";

static const char GuardV = (char)0xA5;

static int fd_count(void) {
  int n = 0;
  for (int i = 0; i < 128; i++)
    if (sys3(SYS_fcntl64, (uint32_t)i, F_GETFD, 0) >= 0) n++;
  return n;
}

static int has_dirent(const char* buf, int len, const char* want, uint64_t* ino_out) {
  int off = 0;
  while (off + 19 <= len) {
    const volatile struct dirent64_32* d = (const volatile struct dirent64_32*)(buf + off);
    uint16_t rl = d->d_reclen;
    if (rl < 20 || off + rl > len) return 0;
    const char* name = buf + off + 19;
    uint32_t max = (uint32_t)rl - 19;
    uint32_t nl = 0;
    while (nl < max && name[nl]) nl++;
    if (nl < max && nl == slen(want)) {
      int same = 1;
      for (uint32_t i = 0; i < nl; i++) if (name[i] != want[i]) same = 0;
      if (same) {
        if (ino_out) *ino_out = d->d_ino;
        return 1;
      }
    }
    off += rl;
  }
  return 0;
}

__attribute__((noreturn, used)) static void start_c(void) {
  puts_("w54_files32: files and time through int $0x80\n");

  // No temporary files from a previous run.
  sys1(SYS_unlink, (uint32_t)(uintptr_t)PathSparse);
  sys1(SYS_unlink, (uint32_t)(uintptr_t)PathPlain);

  int32_t fd_sparse = -1, fd_plain = -1, fd_dir = -1;

  // ---- uname, uid/gid ----
  {
    uint8_t area[398];
    set_bytes(area, GuardV, sizeof area);
    struct utsname32* u = (struct utsname32*)area;
    set_bytes(u, 0, sizeof *u);
    int32_t r = sys1(SYS_uname, (uint32_t)(uintptr_t)u);
    check_eq("uname succeeds", r, 0);
    check("uname sysname is Linux", streq(u->sysname, "Linux"));
    check("uname release, version and machine are non-empty",
          u->release[0] != 0 && u->version[0] != 0 && u->machine[0] != 0);
    check("uname does not write past utsname (390 bytes)", guard_ok(area + 390, 8, (uint8_t)GuardV));
  }
  {
    int32_t uid = sys0(SYS_getuid32), euid = sys0(SYS_geteuid32);
    int32_t gid = sys0(SYS_getgid32), egid = sys0(SYS_getegid32);
    check("getuid32/geteuid32/getgid32/getegid32 succeed and match",
          uid >= 0 && euid >= 0 && gid >= 0 && egid >= 0 && uid == euid && gid == egid);
  }

  // ---- time, gettimeofday, clock_gettime (32 and 64), nanosleep ----
  int32_t now32 = sys1(SYS_time, 0);
  check("time(NULL) returns a positive 32-bit time", now32 > 0);
  {
    uint8_t area[16];
    set_bytes(area, GuardV, sizeof area);
    int32_t* tv = (int32_t*)area;
    *tv = 0;
    int32_t r = sys1(SYS_time, (uint32_t)(uintptr_t)area);
    check("time(tloc) returns the current time", r - now32 <= 1 && now32 - r <= 1);
    check("time(tloc) writes a 32-bit value and leaves the guard",
          (*tv - now32 <= 1 && now32 - *tv <= 1) && guard_ok(area + 4, 12, (uint8_t)GuardV));
  }
  {
    uint8_t area[32];
    set_bytes(area, GuardV, sizeof area);
    struct timeval32* tv = (struct timeval32*)area;
    struct timezone32* tz = (struct timezone32*)(area + 16);
    set_bytes(tv, 0, 8);
    set_bytes(tz, 0, 8);
    int32_t r = sys2(SYS_gettimeofday, (uint32_t)(uintptr_t)tv, (uint32_t)(uintptr_t)tz);
    check_eq("gettimeofday succeeds", r, 0);
    check("gettimeofday writes a 32-bit timeval and leaves the guards",
          tv->tv_sec - now32 <= 1 && now32 - tv->tv_sec <= 1 && tv->tv_usec >= 0 && tv->tv_usec < 1000000 &&
          guard_ok(area + 8, 8, (uint8_t)GuardV) && guard_ok(area + 24, 8, (uint8_t)GuardV));
  }
  {
    uint8_t area[16];
    set_bytes(area, GuardV, sizeof area);
    struct timespec32* ts = (struct timespec32*)area;
    set_bytes(area, 0, 8);
    int32_t r = sys2(SYS_clock_gettime, CLOCK_REALTIME, (uint32_t)(uintptr_t)ts);
    check_eq("clock_gettime(265) succeeds", r, 0);
    check("clock_gettime(265) writes a 32-bit timespec and leaves the guard",
          ts->tv_sec - now32 <= 1 && now32 - ts->tv_sec <= 1 && ts->tv_nsec >= 0 && ts->tv_nsec < 1000000000 &&
          guard_ok(area + 8, 8, (uint8_t)GuardV));
  }
  {
    uint8_t area[24];
    set_bytes(area, GuardV, sizeof area);
    struct timespec64_32* ts = (struct timespec64_32*)area;
    set_bytes(area, 0, 16);
    int32_t r = sys2(SYS_clock_gettime64, CLOCK_REALTIME, (uint32_t)(uintptr_t)ts);
    check_eq("clock_gettime64(403) succeeds", r, 0);
    check("clock_gettime64 writes a 64-bit timespec and leaves the guard",
          ts->tv_sec - (int64_t)now32 <= 1 && (int64_t)now32 - ts->tv_sec <= 1 &&
          ts->tv_nsec >= 0 && ts->tv_nsec < 1000000000 && guard_ok(area + 16, 8, (uint8_t)GuardV));
  }
  {
    struct timespec32 req = { 0, 1000000 };
    uint8_t rem_area[16];
    set_bytes(rem_area, GuardV, sizeof rem_area);
    int32_t r = sys2(SYS_nanosleep, (uint32_t)(uintptr_t)&req, (uint32_t)(uintptr_t)rem_area);
    check_eq("nanosleep(1 ms) succeeds", r, 0);
    struct timespec32 bad = { 0, 1000000000 };
    check_eq("nanosleep with invalid tv_nsec returns EINVAL",
             sys2(SYS_nanosleep, (uint32_t)(uintptr_t)&bad, 0), -LX_EINVAL);
    check_eq("nanosleep with an invalid pointer returns EFAULT", sys2(SYS_nanosleep, 0x10, 0), -LX_EFAULT);
    check("nanosleep did not write the remainder on success", guard_ok(rem_area, 16, (uint8_t)GuardV));
  }

  // ---- EFAULT and structures crossing 4 GiB ----
  check_eq("clock_gettime with a bad pointer returns EFAULT",
           sys2(SYS_clock_gettime, CLOCK_REALTIME, 0x10), -LX_EFAULT);
  check_eq("clock_gettime buffer crossing 4 GiB returns EFAULT",
           sys2(SYS_clock_gettime, CLOCK_REALTIME, 0xfffffffcu), -LX_EFAULT);
  check_eq("clock_gettime64 with a bad pointer returns EFAULT",
           sys2(SYS_clock_gettime64, CLOCK_REALTIME, 0x10), -LX_EFAULT);
  check_eq("gettimeofday with a bad pointer returns EFAULT",
           sys2(SYS_gettimeofday, 0x10, 0), -LX_EFAULT);

  // ---- sparse file larger than 4 GiB ----
  fd_sparse = sys3(SYS_open, (uint32_t)(uintptr_t)PathSparse, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, 0666);
  check("open(O_CREAT|O_LARGEFILE) creates the sparse file", fd_sparse >= 0);
  if (fd_sparse >= 0) {
    uint8_t res_area[16];
    set_bytes(res_area, GuardV, sizeof res_area);
    uint64_t* res = (uint64_t*)res_area;
    *res = 0;
    int32_t r = sys5(SYS__llseek, (uint32_t)fd_sparse, 1 /*high*/, 0x1000 /*low*/, (uint32_t)(uintptr_t)res, 0 /*SEEK_SET*/);
    check_eq("_llseek beyond 4 GiB returns 0", r, 0);
    check_eq64("_llseek writes the 64-bit offset 0x100001000", *res, 0x100001000ULL);
    check("_llseek leaves the control bytes after the result", guard_ok(res_area + 8, 8, (uint8_t)GuardV));

    static const char payload1[32] = "w54 sparse payload at 4 GiB+";
    int32_t w = sys6(SYS_pwrite64, (uint32_t)fd_sparse, (uint32_t)(uintptr_t)payload1, 32,
                     0x1000, 1, 0);
    check_eq("pwrite64 at 4 GiB+ writes 32 bytes", w, 32);
    char rbuf[40];
    set_bytes(rbuf, GuardV, sizeof rbuf);
    int32_t rd = sys6(SYS_pread64, (uint32_t)fd_sparse, (uint32_t)(uintptr_t)rbuf, 32,
                      0x1000, 1, 0);
    check_eq("pread64 at 4 GiB+ reads 32 bytes", rd, 32);
    check("pread64 contents match pwrite64", memeq(rbuf, payload1, 32) && guard_ok((uint8_t*)rbuf + 32, 8, (uint8_t)GuardV));

    uint8_t st_area[104];
    set_bytes(st_area, GuardV, sizeof st_area);
    struct stat64_32* st = (struct stat64_32*)st_area;
    set_bytes(st, 0, sizeof *st);
    check_eq("fstat64 of the sparse file succeeds", sys2(SYS_fstat64, (uint32_t)fd_sparse, (uint32_t)(uintptr_t)st), 0);
    check_eq64("fstat64 reports the 64-bit size at offset 44", (uint64_t)st->st_size, 0x100001020ULL);
    check("fstat64 reports a regular file and leaves the guard",
          (st->st_mode & 0170000) == 0100000 && guard_ok(st_area + 96, 8, (uint8_t)GuardV));

    check_eq("ftruncate64 extends the sparse file to 0x100002000",
             sys6(SYS_ftruncate64, (uint32_t)fd_sparse, 0x2000, 1, 0, 0, 0), 0);
    set_bytes(st_area, 0, sizeof *st);
    check_eq("fstat64 after ftruncate64 succeeds", sys2(SYS_fstat64, (uint32_t)fd_sparse, (uint32_t)(uintptr_t)st), 0);
    check_eq64("ftruncate64 set the 64-bit size", (uint64_t)st->st_size, 0x100002000ULL);
    char zeros[8];
    set_bytes(zeros, GuardV, sizeof zeros);
    int32_t zr = sys6(SYS_pread64, (uint32_t)fd_sparse, (uint32_t)(uintptr_t)zeros, 8,
                      0x1020, 1, 0);
    check_eq("pread64 in the sparse hole reads 8 bytes", zr, 8);
    int allzero = 1;
    for (int i = 0; i < 8; i++) if ((uint8_t)zeros[i] != 0) allzero = 0;
    check("sparse hole reads as zeros", allzero);

    sys1(SYS_close, (uint32_t)fd_sparse);
    fd_sparse = -1;

    check_eq("open of a >4 GiB file without O_LARGEFILE returns EOVERFLOW",
             sys3(SYS_open, (uint32_t)(uintptr_t)PathSparse, O_RDONLY, 0), -LX_EOVERFLOW);
    check_eq("openat without O_LARGEFILE returns EOVERFLOW",
             sys4(SYS_openat, AT_FDCWD, (uint32_t)(uintptr_t)PathSparse, O_RDONLY, 0), -LX_EOVERFLOW);
    int32_t fd2 = sys3(SYS_open, (uint32_t)(uintptr_t)PathSparse, O_RDONLY | O_LARGEFILE, 0);
    check("open with O_LARGEFILE succeeds for the sparse file", fd2 >= 0);
    if (fd2 >= 0) sys1(SYS_close, (uint32_t)fd2);
    int32_t fd3 = sys4(SYS_openat, AT_FDCWD, (uint32_t)(uintptr_t)PathSparse, O_RDONLY | O_LARGEFILE, 0);
    check("openat with O_LARGEFILE succeeds for the sparse file", fd3 >= 0);
    if (fd3 >= 0) sys1(SYS_close, (uint32_t)fd3);

    set_bytes(st_area, GuardV, sizeof st_area);
    memset(st, 0, sizeof *st);
    check_eq("stat64 of the sparse file succeeds", sys2(SYS_stat64, (uint32_t)(uintptr_t)PathSparse, (uint32_t)(uintptr_t)st), 0);
    check_eq64("stat64 reports the 64-bit size", (uint64_t)st->st_size, 0x100002000ULL);
    check("stat64 leaves the control bytes", guard_ok(st_area + 96, 8, (uint8_t)GuardV));

    uint8_t stx_area[264];
    set_bytes(stx_area, GuardV, sizeof stx_area);
    struct statx32* sx = (struct statx32*)stx_area;
    memset(sx, 0, sizeof *sx);
    check_eq("statx of the sparse file succeeds",
             sys5(SYS_statx, AT_FDCWD, (uint32_t)(uintptr_t)PathSparse, 0, 0x7ff /*basic stats*/, (uint32_t)(uintptr_t)sx), 0);
    check_eq64("statx reports the 64-bit size", sx->stx_size, 0x100002000ULL);
    check("statx leaves the control bytes", guard_ok(stx_area + 256, 8, (uint8_t)GuardV));
  }

  // ---- plain file: write/read/readv/writev/lseek/dup/dup2 ----
  fd_plain = sys3(SYS_open, (uint32_t)(uintptr_t)PathPlain, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, 0666);
  check("open creates the plain test file", fd_plain >= 0);
  if (fd_plain >= 0) {
    static const char line[] = "w54 plain file contents\n";
    char wguard[16];
    set_bytes(wguard, GuardV, sizeof wguard);
    int32_t w = sys3(SYS_write, (uint32_t)fd_plain, (uint32_t)(uintptr_t)line, sizeof line - 1);
    check_eq("write writes the plain file", w, sizeof line - 1);
    check_eq("lseek back to 0 returns 0", sys3(SYS_lseek, (uint32_t)fd_plain, 0, 0), 0);
    char rbuf[64];
    set_bytes(rbuf, GuardV, sizeof rbuf);
    int32_t rd = sys3(SYS_read, (uint32_t)fd_plain, (uint32_t)(uintptr_t)rbuf, sizeof line - 1);
    check_eq("read returns the written length", rd, sizeof line - 1);
    check("read contents match and the guard after the buffer is intact",
          memeq(rbuf, line, sizeof line - 1) && guard_ok((uint8_t*)rbuf + sizeof line - 1, 16, (uint8_t)GuardV));

    // iovec32 readv/writev
    char a[6] = "abcde", b[6] = "FGHIJ";
    uint8_t iov_area[32];
    set_bytes(iov_area, GuardV, sizeof iov_area);
    struct iovec32* wiov = (struct iovec32*)iov_area;
    wiov[0].iov_base = (uint32_t)(uintptr_t)a; wiov[0].iov_len = 5;
    wiov[1].iov_base = (uint32_t)(uintptr_t)b; wiov[1].iov_len = 5;
    check_eq("lseek to 0 before writev", sys3(SYS_lseek, (uint32_t)fd_plain, 0, 0), 0);
    int32_t wv = sys3(SYS_writev, (uint32_t)fd_plain, (uint32_t)(uintptr_t)wiov, 2);
    check_eq("writev with iovec32 writes 10 bytes", wv, 10);
    check("writev leaves the iovec32 array and its guard intact", guard_ok(iov_area + 16, 16, (uint8_t)GuardV));
    char ra[6], rb[6];
    set_bytes(ra, 0, sizeof ra); set_bytes(rb, 0, sizeof rb);
    set_bytes(iov_area, GuardV, sizeof iov_area);
    struct iovec32* riov = (struct iovec32*)iov_area;
    riov[0].iov_base = (uint32_t)(uintptr_t)ra; riov[0].iov_len = 5;
    riov[1].iov_base = (uint32_t)(uintptr_t)rb; riov[1].iov_len = 5;
    check_eq("lseek to 0 before readv", sys3(SYS_lseek, (uint32_t)fd_plain, 0, 0), 0);
    int32_t rv = sys3(SYS_readv, (uint32_t)fd_plain, (uint32_t)(uintptr_t)riov, 2);
    check_eq("readv with iovec32 reads 10 bytes", rv, 10);
    check("readv contents match and the iovec32 guard is intact",
          memeq(ra, a, 5) && memeq(rb, b, 5) && guard_ok(iov_area + 16, 16, (uint8_t)GuardV));

    int32_t d = sys1(SYS_dup, (uint32_t)fd_plain);
    check("dup returns a new fd", d >= 0 && d != fd_plain);
    int32_t d2 = sys2(SYS_dup2, (uint32_t)fd_plain, 50);
    check_eq("dup2 to fd 50 returns 50", d2, 50);
    int32_t fl = sys3(SYS_fcntl64, 50, F_GETFL, 0);
    check("fcntl64 F_GETFL on the dup2 fd succeeds", fl >= 0);
    sys1(SYS_close, (uint32_t)d);
    if (d2 == 50) sys1(SYS_close, 50);
    int32_t fl2 = sys3(SYS_fcntl64, (uint32_t)fd_plain, F_SETFD, FD_CLOEXEC);
    check_eq("fcntl64 F_SETFD succeeds", fl2, 0);
    check_eq("fcntl64 F_GETFD reports FD_CLOEXEC", sys3(SYS_fcntl64, (uint32_t)fd_plain, F_GETFD, 0), FD_CLOEXEC);

    // fcntl64 flock64
    uint8_t lock_area[32];
    set_bytes(lock_area, GuardV, sizeof lock_area);
    struct flock64_32* lk = (struct flock64_32*)lock_area;
    set_bytes(lk, 0, 24);
    lk->l_type = F_WRLCK; lk->l_whence = 0; lk->l_start = 0; lk->l_len = 0; lk->l_pid = 0;
    check_eq("fcntl64 F_SETLK64 sets a lock", sys3(SYS_fcntl64, (uint32_t)fd_plain, F_SETLK64, (uint32_t)(uintptr_t)lk), 0);
    lk->l_type = F_WRLCK;
    check_eq("fcntl64 F_GETLK64 succeeds", sys3(SYS_fcntl64, (uint32_t)fd_plain, F_GETLK64, (uint32_t)(uintptr_t)lk), 0);
    check("fcntl64 F_GETLK64 writes 24 bytes and leaves the guard", guard_ok(lock_area + 24, 8, (uint8_t)GuardV));
    lk->l_type = 99;
    check_eq("fcntl64 F_SETLK64 with an invalid type returns EINVAL",
             sys3(SYS_fcntl64, (uint32_t)fd_plain, F_SETLK64, (uint32_t)(uintptr_t)lk), -LX_EINVAL);
    check_eq("fcntl64 F_GETLK64 with a bad pointer returns EFAULT",
             sys3(SYS_fcntl64, (uint32_t)fd_plain, F_GETLK64, 0x10), -LX_EFAULT);

    // stat/fstat/fstatat/statx on the plain file
    uint8_t st_area[104], st2_area[104];
    set_bytes(st_area, GuardV, sizeof st_area);
    struct stat64_32* st = (struct stat64_32*)st_area;
    memset(st, 0, sizeof *st);
    check_eq("fstat64 on the plain fd succeeds",
             sys2(SYS_fstat64, (uint32_t)fd_plain, (uint32_t)(uintptr_t)st), 0);
    uint64_t plain_ino = st->st_ino;
    int64_t plain_size = st->st_size;
    check("fstat64 leaves the guard after stat64", guard_ok(st_area + 96, 8, (uint8_t)GuardV));
    check("fstat64 reports the file size", plain_size > 0);

    set_bytes(st2_area, GuardV, sizeof st2_area);
    struct stat64_32* st2 = (struct stat64_32*)st2_area;
    memset(st2, 0, sizeof *st2);
    check_eq("stat64 on the plain file succeeds", sys2(SYS_stat64, (uint32_t)(uintptr_t)PathPlain, (uint32_t)(uintptr_t)st2), 0);
    check_eq64("stat64 inode matches fstat64", st2->st_ino, plain_ino);
    check_eq64("stat64 size matches fstat64", (uint64_t)st2->st_size, (uint64_t)plain_size);
    check("stat64 leaves the guard", guard_ok(st2_area + 96, 8, (uint8_t)GuardV));

    memset(st2, 0, sizeof *st2);
    check_eq("lstat64 on the plain file succeeds", sys2(SYS_lstat64, (uint32_t)(uintptr_t)PathPlain, (uint32_t)(uintptr_t)st2), 0);
    check_eq64("lstat64 inode matches fstat64", st2->st_ino, plain_ino);
    memset(st2, 0, sizeof *st2);
    check_eq("fstatat64(AT_FDCWD) succeeds",
             sys4(SYS_fstatat64, AT_FDCWD, (uint32_t)(uintptr_t)PathPlain, (uint32_t)(uintptr_t)st2, 0), 0);
    check_eq64("fstatat64 inode matches fstat64", st2->st_ino, plain_ino);
    memset(st2, 0, sizeof *st2);
    check_eq("fstatat64 of a missing file returns ENOENT",
             sys4(SYS_fstatat64, AT_FDCWD, (uint32_t)(uintptr_t)"/bin/no_such_w54", (uint32_t)(uintptr_t)st2, 0), -LX_ENOENT);

    uint8_t stx_area[264];
    set_bytes(stx_area, GuardV, sizeof stx_area);
    struct statx32* sx = (struct statx32*)stx_area;
    memset(sx, 0, sizeof *sx);
    check_eq("statx on the plain file succeeds",
             sys5(SYS_statx, AT_FDCWD, (uint32_t)(uintptr_t)PathPlain, 0, 0x7ff, (uint32_t)(uintptr_t)sx), 0);
    check_eq64("statx inode matches fstat64", sx->stx_ino, plain_ino);
    check_eq64("statx size matches fstat64", sx->stx_size, (uint64_t)plain_size);
    check("statx leaves the guard", guard_ok(stx_area + 256, 8, (uint8_t)GuardV));

    // EFAULT/4 GiB cases on stat64 and writev/readv/write/read
    check_eq("stat64 with a bad pointer returns EFAULT",
             sys2(SYS_stat64, (uint32_t)(uintptr_t)PathPlain, 0x10), -LX_EFAULT);
    check_eq("stat64 buffer crossing 4 GiB returns EFAULT",
             sys2(SYS_stat64, (uint32_t)(uintptr_t)PathPlain, 0xffffff80u), -LX_EFAULT);
    check_eq("writev with a bad iovec pointer returns EFAULT",
             sys3(SYS_writev, (uint32_t)fd_plain, 0x10, 1), -LX_EFAULT);
    set_bytes(iov_area, GuardV, sizeof iov_area);
    struct iovec32* ciov = (struct iovec32*)iov_area;
    ciov[0].iov_base = 0xfffff000u; ciov[0].iov_len = 0x2000;
    check_eq("writev with a buffer crossing 4 GiB returns EFAULT",
             sys3(SYS_writev, (uint32_t)fd_plain, (uint32_t)(uintptr_t)ciov, 1), -LX_EFAULT);
    check("writev crossing 4 GiB leaves the iovec guard", guard_ok(iov_area + 8, 24, (uint8_t)GuardV));
    check_eq("write with a buffer crossing 4 GiB returns EFAULT",
             sys3(SYS_write, (uint32_t)fd_plain, 0xfffff000u, 0x2000), -LX_EFAULT);
    check_eq("read with a buffer crossing 4 GiB returns EFAULT",
             sys3(SYS_read, (uint32_t)fd_plain, 0xfffff000u, 0x2000), -LX_EFAULT);
    ciov[0].iov_base = 0xfffff000u; ciov[0].iov_len = 0x2000;
    check_eq("readv with a buffer crossing 4 GiB returns EFAULT",
             sys3(SYS_readv, (uint32_t)fd_plain, (uint32_t)(uintptr_t)ciov, 1), -LX_EFAULT);
    // The file must still have its original contents.
    set_bytes(st2, 0, sizeof *st2);
    check_eq("fstat64 after the failed writes succeeds", sys2(SYS_fstat64, (uint32_t)fd_plain, (uint32_t)(uintptr_t)st2), 0);
    check_eq64("failed writes did not change the file size", (uint64_t)st2->st_size, (uint64_t)plain_size);

    // ioctl: TCGETS/TIOCGWINSZ reach LKD; an unsupported command is refused and logged.
    uint8_t term_area[48];
    set_bytes(term_area, GuardV, sizeof term_area);
    struct termios36* tm = (struct termios36*)term_area;
    memset(tm, 0, sizeof *tm);
    int32_t ir = sys3(SYS_ioctl, (uint32_t)fd_plain, TCGETS, (uint32_t)(uintptr_t)tm);
    check_eq("ioctl TCGETS on a regular file returns ENOTTY", ir, -LX_ENOTTY);
    check("failed ioctl TCGETS leaves the termios guard", guard_ok(term_area + 36, 12, (uint8_t)GuardV));
    uint8_t ws_area[16];
    set_bytes(ws_area, GuardV, sizeof ws_area);
    struct winsize8* ws = (struct winsize8*)ws_area;
    memset(ws, 0, sizeof *ws);
    check_eq("ioctl TIOCGWINSZ on a regular file returns ENOTTY",
             sys3(SYS_ioctl, (uint32_t)fd_plain, TIOCGWINSZ, (uint32_t)(uintptr_t)ws), -LX_ENOTTY);
    check("failed ioctl TIOCGWINSZ leaves the winsize guard", guard_ok(ws_area + 8, 8, (uint8_t)GuardV));
    check_eq("ioctl with an unsupported command returns ENOTTY",
             sys3(SYS_ioctl, (uint32_t)fd_plain, 0xdeadbeefu, 0), -LX_ENOTTY);

    // access/readlink/getcwd
    check_eq("access(path, R_OK) succeeds", sys2(SYS_access, (uint32_t)(uintptr_t)PathSelf, R_OK), 0);
    check_eq("access(missing, F_OK) returns ENOENT",
             sys2(SYS_access, (uint32_t)(uintptr_t)"/bin/no_such_w54", F_OK), -LX_ENOENT);
    check_eq("access with invalid mode returns EINVAL",
             sys2(SYS_access, (uint32_t)(uintptr_t)PathSelf, 8), -LX_EINVAL);
    {
      char area[272];
      set_bytes(area, GuardV, sizeof area);
      int32_t r = sys3(SYS_readlink, (uint32_t)(uintptr_t)"/proc/self/exe", (uint32_t)(uintptr_t)area, 255);
      const char* want = "/bin/w54_files32";
      check("readlink(/proc/self/exe) returns the guest path",
            r == (int32_t)slen(want) && memeq(area, want, slen(want)));
      check("readlink leaves the control bytes", guard_ok((uint8_t*)area + 256, 16, (uint8_t)GuardV));
      check_eq("readlink with bufsiz 0 returns EINVAL",
               sys3(SYS_readlink, (uint32_t)(uintptr_t)"/proc/self/exe", (uint32_t)(uintptr_t)area, 0), -LX_EINVAL);
    }
    {
      char area[136];
      set_bytes(area, GuardV, sizeof area);
      int32_t r = sys2(SYS_getcwd, (uint32_t)(uintptr_t)area, 128);
      check("getcwd returns the absolute path", r > 0 && area[0] == '/' && area[r - 1] == 0);
      check("getcwd leaves the control bytes", guard_ok((uint8_t*)area + 128, 8, (uint8_t)GuardV));
    }
  }

  // ---- getdents64: contents and inode checked against stat64 ----
  fd_dir = sys3(SYS_open, (uint32_t)(uintptr_t)"/bin", O_RDONLY | O_DIRECTORY | O_LARGEFILE, 0);
  check("open /bin as a directory succeeds", fd_dir >= 0);
  if (fd_dir >= 0) {
    static char dbuf[4096 + 16];
    set_bytes(dbuf, GuardV, sizeof dbuf);
    int32_t n = sys3(SYS_getdents64, (uint32_t)fd_dir, (uint32_t)(uintptr_t)dbuf, 4096);
    check("getdents64 returns directory records", n > 0);
    if (n > 0) {
      uint64_t ino_plain = 0, ino_self = 0;
      check("getdents64 lists w54_files32", has_dirent(dbuf, n, "w54_files32", &ino_self));
      check("getdents64 lists w54_tmp_plain", has_dirent(dbuf, n, "w54_tmp_plain", &ino_plain));
      check("getdents64 lists w54_tmp_sparse", has_dirent(dbuf, n, "w54_tmp_sparse", NULL));
      if (fd_plain >= 0) {
        uint8_t st_area[104];
        set_bytes(st_area, GuardV, sizeof st_area);
        struct stat64_32* st = (struct stat64_32*)st_area;
        memset(st, 0, sizeof *st);
        sys2(SYS_fstat64, (uint32_t)fd_plain, (uint32_t)(uintptr_t)st);
        check_eq64("getdents64 d_ino of w54_tmp_plain matches fstat64", ino_plain, st->st_ino);
      }
      // Validate each record: size, alignment, NUL name, positive d_off.
      int off = 0, good = 1;
      while (off + 19 <= n) {
        const volatile struct dirent64_32* d = (const volatile struct dirent64_32*)(dbuf + off);
        uint16_t rl = d->d_reclen;
        if (rl < 20 || (rl & 7) || off + rl > n || d->d_off <= 0) { good = 0; break; }
        uint32_t nl = 0;
        while (19u + nl < rl && dbuf[off + 19 + nl]) nl++;
        if (19u + nl >= rl) { good = 0; break; }
        off += rl;
      }
      check("getdents64 records are 8-aligned with NUL-terminated names and d_off", good && off == n);
    }
    check("getdents64 leaves the control bytes", guard_ok((uint8_t*)dbuf + 4096, 16, (uint8_t)GuardV));
    int32_t e = sys3(SYS_getdents64, (uint32_t)fd_dir, (uint32_t)(uintptr_t)dbuf, 4096);
    check_eq("second getdents64 at EOF returns 0", e, 0);
    sys1(SYS_close, (uint32_t)fd_dir);
    fd_dir = -1;
    if (fd_plain >= 0)
      check_eq("getdents64 on a regular file returns ENOTDIR",
               sys3(SYS_getdents64, (uint32_t)fd_plain, (uint32_t)(uintptr_t)dbuf, 4096), -LX_ENOTDIR);
  }

  // ---- dup2/dirfd fstatat64 and unlink cleanup of plain file ----
  if (fd_plain >= 0) {
    int32_t dfd = sys3(SYS_open, (uint32_t)(uintptr_t)"/bin", O_RDONLY | O_DIRECTORY | O_LARGEFILE, 0);
    if (dfd >= 0) {
      uint8_t st_area[104];
      set_bytes(st_area, GuardV, sizeof st_area);
      struct stat64_32* st = (struct stat64_32*)st_area;
      memset(st, 0, sizeof *st);
      check_eq("fstatat64 with /bin dirfd succeeds",
               sys4(SYS_fstatat64, (uint32_t)dfd, (uint32_t)(uintptr_t)"w54_tmp_plain", (uint32_t)(uintptr_t)st, 0), 0);
      check("fstatat64 leaves the guard", guard_ok(st_area + 96, 8, (uint8_t)GuardV));
      sys1(SYS_close, (uint32_t)dfd);
    }
    sys1(SYS_close, (uint32_t)fd_plain);
    fd_plain = -1;
  }

  // ---- 1000 open/close cycles: no fd table growth ----
  {
    int before = fd_count();
    int ok = 1;
    for (int i = 0; i < 1000; i++) {
      int32_t f = sys3(SYS_open, (uint32_t)(uintptr_t)PathPlain, O_RDONLY | O_LARGEFILE, 0);
      if (f < 0) { ok = 0; break; }
      if (sys1(SYS_close, (uint32_t)f) != 0) { ok = 0; break; }
    }
    int after = fd_count();
    check("1000 open/close cycles all succeed", ok);
    check_eq("fd count is unchanged after 1000 open/close cycles", after, before);
    puts_("open/close loop: fds ");
    put_dec(before);
    puts_(" -> ");
    put_dec(after);
    puts_("\n");
  }

  // ---- cleanup: only files inside the guest root were created ----
  if (fd_sparse >= 0) sys1(SYS_close, (uint32_t)fd_sparse);
  if (fd_plain >= 0) sys1(SYS_close, (uint32_t)fd_plain);
  if (fd_dir >= 0) sys1(SYS_close, (uint32_t)fd_dir);
  int32_t u1 = sys1(SYS_unlink, (uint32_t)(uintptr_t)PathSparse);
  int32_t u2 = sys1(SYS_unlink, (uint32_t)(uintptr_t)PathPlain);
  check("unlink removes the temporary files", (u1 == 0 || u1 == -LX_ENOENT) && (u2 == 0 || u2 == -LX_ENOENT));
  check_eq("unlinked sparse file is gone",
           sys2(SYS_access, (uint32_t)(uintptr_t)PathSparse, F_OK), -LX_ENOENT);
  check_eq("unlinked plain file is gone",
           sys2(SYS_access, (uint32_t)(uintptr_t)PathPlain, F_OK), -LX_ENOENT);
  check_eq("unlink of a missing file returns ENOENT",
           sys1(SYS_unlink, (uint32_t)(uintptr_t)PathPlain), -LX_ENOENT);

  puts_(g_fail ? "w54_files32: FAILED " : "w54_files32: PASS ");
  put_dec(g_total - g_fail);
  puts_("/");
  put_dec(g_total);
  puts_("\n");
  sys1(SYS_exit_group, (uint32_t)(g_fail ? 1 : 0));
  __builtin_unreachable();
}

__attribute__((naked, noreturn)) void _start(void) {
  __asm__ volatile(
    "andl $-16, %esp\n\t"
    "call start_c\n\t"
    "hlt\n\t");
}
