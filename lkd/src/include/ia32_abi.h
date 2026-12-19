/* ia32_abi.h: layouts of i386 kernel structures that differ from x86-64.
 *
 * Used by LKD syscall handlers when called through int $0x80 (rq->ia32_nr != 0), never by the process
 * bitness flag. On i386 a 64-bit field is aligned to 4 bytes, so packed layouts with explicit types are
 * required on the 64-bit host compiler. */
#ifndef LKD_IA32_ABI_H
#define LKD_IA32_ABI_H

#include <stddef.h>
#include <stdint.h>

#include <lkd/abi_x64.h>
#include <lkd/lkd.h>

/* arch/x86/include/uapi/asm/stat.h struct stat64 (i386): 96 bytes. */
struct lkd_ia32_stat64 {
    uint64_t st_dev;          /* 0 */
    uint8_t __pad0[4];        /* 8 */
    uint32_t __st_ino;        /* 12 */
    uint32_t st_mode;         /* 16 */
    uint32_t st_nlink;        /* 20 */
    uint32_t st_uid;          /* 24 */
    uint32_t st_gid;          /* 28 */
    uint64_t st_rdev;         /* 32 */
    uint8_t __pad3[4];        /* 40 */
    int64_t st_size;          /* 44 */
    uint32_t st_blksize;      /* 52 */
    uint64_t st_blocks;       /* 56 */
    uint32_t atime_sec;        /* 64 */
    uint32_t atime_nsec;   /* 68 */
    uint32_t mtime_sec;        /* 72 */
    uint32_t mtime_nsec;   /* 76 */
    uint32_t ctime_sec;        /* 80 */
    uint32_t ctime_nsec;   /* 84 */
    uint64_t st_ino;          /* 88 */
} __attribute__((packed));
_Static_assert(sizeof(struct lkd_ia32_stat64) == 96, "i386 stat64 size");
_Static_assert(offsetof(struct lkd_ia32_stat64, st_mode) == 16, "i386 stat64 st_mode");
_Static_assert(offsetof(struct lkd_ia32_stat64, st_nlink) == 20, "i386 stat64 st_nlink");
_Static_assert(offsetof(struct lkd_ia32_stat64, st_size) == 44, "i386 stat64 st_size");
_Static_assert(offsetof(struct lkd_ia32_stat64, st_blocks) == 56, "i386 stat64 st_blocks");
_Static_assert(offsetof(struct lkd_ia32_stat64, st_ino) == 88, "i386 stat64 st_ino");

/* i386 struct flock64: 24 bytes, l_start at 4, l_len at 12, l_pid at 20. */
struct lkd_ia32_flock64 {
    int16_t l_type;
    int16_t l_whence;
    int64_t l_start;
    int64_t l_len;
    int32_t l_pid;
} __attribute__((packed));
_Static_assert(sizeof(struct lkd_ia32_flock64) == 24, "i386 flock64 size");
_Static_assert(offsetof(struct lkd_ia32_flock64, l_start) == 4, "i386 flock64 l_start");
_Static_assert(offsetof(struct lkd_ia32_flock64, l_len) == 12, "i386 flock64 l_len");
_Static_assert(offsetof(struct lkd_ia32_flock64, l_pid) == 20, "i386 flock64 l_pid");

/* i386 iovec: two 32-bit words, 8 bytes. */
struct lkd_ia32_iovec {
    uint32_t iov_base;
    uint32_t iov_len;
};
_Static_assert(sizeof(struct lkd_ia32_iovec) == 8, "i386 iovec size");
_Static_assert(offsetof(struct lkd_ia32_iovec, iov_len) == 4, "i386 iovec iov_len");

/* i386 32-bit timespec (clock_gettime 265, nanosleep 162): 8 bytes, two 32-bit longs. */
struct lkd_ia32_timespec {
    int32_t tv_sec;
    int32_t tv_nsec;
};
_Static_assert(sizeof(struct lkd_ia32_timespec) == 8, "i386 timespec size");
_Static_assert(offsetof(struct lkd_ia32_timespec, tv_nsec) == 4, "i386 timespec tv_nsec");

/* i386 64-bit timespec (clock_gettime64 403): u64 fields aligned to 4, offsets 0 and 8, size 16. */
struct lkd_ia32_timespec64 {
    int64_t tv_sec;
    int64_t tv_nsec;
} __attribute__((packed));
_Static_assert(sizeof(struct lkd_ia32_timespec64) == 16, "i386 timespec64 size");
_Static_assert(offsetof(struct lkd_ia32_timespec64, tv_nsec) == 8, "i386 timespec64 tv_nsec");

/* i386 timeval (gettimeofday 78): 8 bytes. */
struct lkd_ia32_timeval {
    int32_t tv_sec;
    int32_t tv_usec;
};
_Static_assert(sizeof(struct lkd_ia32_timeval) == 8, "i386 timeval size");
_Static_assert(offsetof(struct lkd_ia32_timeval, tv_usec) == 4, "i386 timeval tv_usec");

/* i386 utsname: same 390-byte six-field layout as x86-64. */
struct lkd_ia32_utsname {
    char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65];
};
_Static_assert(sizeof(struct lkd_ia32_utsname) == 390, "i386 utsname size");
_Static_assert(offsetof(struct lkd_ia32_utsname, machine) == 260, "i386 utsname machine");

/* i386 getdents64 record: same layout as x86-64 (d_name at 19). */
struct lkd_ia32_linux_dirent64 {
    uint64_t d_ino;
    int64_t d_off;
    uint16_t d_reclen;
    uint8_t d_type;
    char d_name[];
};
_Static_assert(offsetof(struct lkd_ia32_linux_dirent64, d_off) == 8, "i386 dirent64 d_off");
_Static_assert(offsetof(struct lkd_ia32_linux_dirent64, d_reclen) == 16, "i386 dirent64 d_reclen");
_Static_assert(offsetof(struct lkd_ia32_linux_dirent64, d_type) == 18, "i386 dirent64 d_type");
_Static_assert(offsetof(struct lkd_ia32_linux_dirent64, d_name) == 19, "i386 dirent64 d_name");

/* i386 statx (383): 256 bytes, the same offsets as x86-64. */
struct lkd_ia32_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t _spare0;
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    struct { int64_t tv_sec; uint32_t tv_nsec; int32_t _pad; } stx_atime, stx_btime, stx_ctime, stx_mtime;
    uint32_t stx_rdev_major, stx_rdev_minor, stx_dev_major, stx_dev_minor;
    uint64_t stx_mnt_id;
    uint32_t stx_dio_mem_align, stx_dio_offset_align;
    uint64_t stx_subvol;
    uint32_t stx_atomic_write_unit_min, stx_atomic_write_unit_max, stx_atomic_write_segments_max;
    uint32_t _spare1;
    uint64_t _spare3[9];
};
_Static_assert(sizeof(struct lkd_ia32_statx) == 256, "i386 statx size");
_Static_assert(offsetof(struct lkd_ia32_statx, stx_atime) == 64, "i386 statx stx_atime");
_Static_assert(offsetof(struct lkd_ia32_statx, stx_mtime) == 112, "i386 statx stx_mtime");
_Static_assert(offsetof(struct lkd_ia32_statx, stx_rdev_major) == 128, "i386 statx stx_rdev_major");
_Static_assert(offsetof(struct lkd_ia32_statx, stx_subvol) == 160, "i386 statx stx_subvol");

/* struct compat_sigaction (rt_sigaction 174): 20 bytes, the mask unaligned. */
struct lkd_ia32_sigaction {
    uint32_t handler, flags, restorer;
    uint32_t mask[2];
};
_Static_assert(sizeof(struct lkd_ia32_sigaction) == 20, "i386 sigaction size");

/* compat_stack_t (sigaltstack 186). */
struct lkd_ia32_stack {
    uint32_t ss_sp;
    int32_t ss_flags;
    uint32_t ss_size;
};
_Static_assert(sizeof(struct lkd_ia32_stack) == 12, "i386 stack_t size");

/* struct compat_rusage (wait4 114): 18 words. */
struct lkd_ia32_rusage {
    struct lkd_ia32_timeval ru_utime, ru_stime;
    int32_t counters[14];
};
_Static_assert(sizeof(struct lkd_ia32_rusage) == 72, "i386 rusage size");

/* struct compat_rlimit (ugetrlimit 191). */
struct lkd_ia32_rlimit {
    uint32_t rlim_cur, rlim_max;
};
_Static_assert(sizeof(struct lkd_ia32_rlimit) == 8, "i386 rlimit size");

/* struct compat_msghdr, compat_mmsghdr and compat_cmsghdr (sendmsg 370, recvmsg 372, sendmmsg 345, recvmmsg 337/417). */
struct lkd_ia32_msghdr {
    uint32_t msg_name;
    int32_t msg_namelen;
    uint32_t msg_iov, msg_iovlen, msg_control, msg_controllen, msg_flags;
};
_Static_assert(sizeof(struct lkd_ia32_msghdr) == 28, "i386 msghdr size");

struct lkd_ia32_mmsghdr {
    struct lkd_ia32_msghdr msg_hdr;
    uint32_t msg_len;
};
_Static_assert(sizeof(struct lkd_ia32_mmsghdr) == 32, "i386 mmsghdr size");

struct lkd_ia32_cmsghdr {
    uint32_t cmsg_len;
    int32_t cmsg_level, cmsg_type;
};
_Static_assert(sizeof(struct lkd_ia32_cmsghdr) == 12, "i386 cmsghdr size");

/* struct robust_list_head of a compat task (set_robust_list 311). */
struct lkd_ia32_robust_list_head {
    uint32_t list;
    int32_t futex_offset;
    uint32_t list_op_pending;
};
_Static_assert(sizeof(struct lkd_ia32_robust_list_head) == 12, "i386 robust_list_head size");

/* get_old_timespec32(): the {s32 sec, s32 nsec} timespec of the calls without _time64. 0 or -1 (bad address). */
static inline int lkd_ia32_read_ts32(uint64_t gva, struct lx_timespec *ts)
{
    int32_t v[2];
    if (lkd_user_read(gva, v, sizeof v) < 0) return -1;
    ts->tv_sec = v[0];
    ts->tv_nsec = v[1];
    return 0;
}

static inline int lkd_ia32_write_ts32(uint64_t gva, const struct lx_timespec *ts)
{
    int32_t v[2] = { (int32_t)ts->tv_sec, (int32_t)ts->tv_nsec };
    return lkd_user_write(gva, v, sizeof v) < 0 ? -1 : 0;
}

/* get_timespec64(): a 64-bit timespec; for a compat call the upper half of tv_nsec is padding and is dropped. */
static inline int lkd_read_ts64(uint64_t gva, struct lx_timespec *ts, int compat)
{
    if (lkd_user_read(gva, ts, sizeof *ts) < 0) return -1;
    if (compat) ts->tv_nsec &= 0xffffffff;
    return 0;
}

/* struct compat_old_sigaction (sigaction 67), include/linux/compat.h v6.12. */
struct lkd_ia32_old_sigaction {
    uint32_t handler, mask, flags, restorer;
};
_Static_assert(sizeof(struct lkd_ia32_old_sigaction) == 16, "i386 old sigaction size");

/* struct compat_sysinfo (sysinfo 116), kernel/sys.c v6.12. */
struct lkd_ia32_sysinfo {
    int32_t uptime;
    uint32_t loads[3], totalram, freeram, sharedram, bufferram, totalswap, freeswap;
    uint16_t procs, pad;
    uint32_t totalhigh, freehigh, mem_unit;
    char f[8];
};
_Static_assert(sizeof(struct lkd_ia32_sysinfo) == 64, "i386 sysinfo size");

/* struct compat_statfs64 (statfs64 268, fstatfs64 269): packed to 4 on x86, 84 bytes. */
struct __attribute__((packed, aligned(4))) lkd_ia32_statfs64 {
    uint32_t f_type, f_bsize;
    uint64_t f_blocks, f_bfree, f_bavail, f_files, f_ffree;
    int32_t f_fsid[2];
    uint32_t f_namelen, f_frsize, f_flags, f_spare[4];
};
_Static_assert(sizeof(struct lkd_ia32_statfs64) == 84, "i386 statfs64 size");

/* struct old_itimerspec32 (timerfd_settime 325, timerfd_gettime 326). */
struct lkd_ia32_itimerspec {
    int32_t interval_sec, interval_nsec, value_sec, value_nsec;
};
_Static_assert(sizeof(struct lkd_ia32_itimerspec) == 16, "i386 itimerspec size");

/* struct compat_ifreq and compat_ifconf (the SIOCG* ioctls of a socket). */
struct lkd_ia32_ifreq {
    uint8_t name[16], u[16];
};
_Static_assert(sizeof(struct lkd_ia32_ifreq) == 32, "i386 ifreq size");
struct lkd_ia32_ifconf {
    int32_t len;
    uint32_t buf;
};
_Static_assert(sizeof(struct lkd_ia32_ifconf) == 8, "i386 ifconf size");

#endif
