// SPDX-License-Identifier: MIT
// int $0x80: Linux's 32-bit system call entry, which a kernel with IA32 emulation also serves for 64-bit code.
// The call table is chosen by the entry (int $0x80), not by the process mode: 64-bit code can make ia32 calls too.
// The process flag set by exec only affects where memory is placed (below 4 GiB). Calls follow the i386 ABI:
// arguments are 32-bit in ebx, ecx, edx, esi, edi, ebp; pointers and lengths are zero-extended, signed arguments
// (fds, lseek offsets) sign-extended. Unknown calls return -ENOSYS and log their number.
// set_thread_area/get_thread_area follow arch/x86/kernel/tls.c; the TLS entries live in the thread's GDT
// (GuestThread::Gdt), where FEXCore reads the descriptor of a selector that a segment register loads.
#include "Host.h"

#include <lkd/abi_x64.h>
#include <lkd/lkd.h>

#include <FEXCore/Core/X86Enums.h>

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <unordered_set>

extern "C" void fexdarwin_lkd_guard_close_all(void);

namespace {
using FEXCore::Core::CPUState;
namespace X = FEXCore::X86State;

constexpr uint32_t IA32_NR_set_thread_area = 243, IA32_NR_get_thread_area = 244;
constexpr uint32_t IA32_NR_mmap = 90;
constexpr uint64_t IA32_TASK_SIZE = 0x1'0000'0000ULL;
// arch/x86/include/asm/segment.h (64-bit): GDT entries 12 to 14 are the three TLS entries of a thread.
constexpr int GDT_ENTRY_TLS_MIN = 12, GDT_ENTRY_TLS_MAX = 14;

constexpr uint64_t IA32_MAP_FIXED = 0x10;
constexpr uint64_t IA32_MAP_FIXED_NOREPLACE = 0x100000;
constexpr uint64_t IA32_MREMAP_FIXED = 2;

// i386 old_mmap argument block (arch/x86/kernel/sys_ia32.c struct mmap_arg_struct): six 32-bit words, 24 bytes.
struct Ia32MmapArg {
  uint32_t addr, len, prot, flags, fd, offset;
};
static_assert(sizeof(Ia32MmapArg) == 24, "i386 mmap_arg_struct size");
static_assert(offsetof(Ia32MmapArg, addr) == 0, "mmap_arg_struct.addr");
static_assert(offsetof(Ia32MmapArg, len) == 4, "mmap_arg_struct.len");
static_assert(offsetof(Ia32MmapArg, prot) == 8, "mmap_arg_struct.prot");
static_assert(offsetof(Ia32MmapArg, flags) == 12, "mmap_arg_struct.flags");
static_assert(offsetof(Ia32MmapArg, fd) == 16, "mmap_arg_struct.fd");
static_assert(offsetof(Ia32MmapArg, offset) == 20, "mmap_arg_struct.offset");
static_assert(sizeof(lx_user_desc) == 16, "i386 user_desc size");
static_assert(offsetof(lx_user_desc, entry_number) == 0, "user_desc.entry_number");
static_assert(offsetof(lx_user_desc, base_addr) == 4, "user_desc.base_addr");
static_assert(offsetof(lx_user_desc, limit) == 8, "user_desc.limit");
static_assert(offsetof(lx_user_desc, flags) == 12, "user_desc.flags");

// i386 kernel structures that differ from the x86-64 ones. On i386 a 64-bit field is aligned to 4 bytes.
struct Ia32Stat64 {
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
static_assert(sizeof(Ia32Stat64) == 96, "i386 stat64 size");
static_assert(offsetof(Ia32Stat64, st_size) == 44, "i386 stat64 st_size");
static_assert(offsetof(Ia32Stat64, st_blocks) == 56, "i386 stat64 st_blocks");
static_assert(offsetof(Ia32Stat64, st_ino) == 88, "i386 stat64 st_ino");

struct Ia32Flock64 {
  int16_t l_type, l_whence;
  int64_t l_start, l_len;
  int32_t l_pid;
} __attribute__((packed));
static_assert(sizeof(Ia32Flock64) == 24, "i386 flock64 size");
static_assert(offsetof(Ia32Flock64, l_start) == 4, "i386 flock64 l_start");
static_assert(offsetof(Ia32Flock64, l_len) == 12, "i386 flock64 l_len");
static_assert(offsetof(Ia32Flock64, l_pid) == 20, "i386 flock64 l_pid");

struct Ia32Iovec {
  uint32_t iov_base, iov_len;
};
static_assert(sizeof(Ia32Iovec) == 8, "i386 iovec size");
static_assert(offsetof(Ia32Iovec, iov_len) == 4, "i386 iovec iov_len");

struct Ia32Timespec32 {
  int32_t tv_sec, tv_nsec;
};
static_assert(sizeof(Ia32Timespec32) == 8, "i386 timespec size");
static_assert(offsetof(Ia32Timespec32, tv_nsec) == 4, "i386 timespec tv_nsec");

struct Ia32Timespec64 {
  int64_t tv_sec, tv_nsec;
} __attribute__((packed));
static_assert(sizeof(Ia32Timespec64) == 16, "i386 timespec64 size");
static_assert(offsetof(Ia32Timespec64, tv_nsec) == 8, "i386 timespec64 tv_nsec");

struct Ia32Timeval32 {
  int32_t tv_sec, tv_usec;
};
static_assert(sizeof(Ia32Timeval32) == 8, "i386 timeval size");
static_assert(offsetof(Ia32Timeval32, tv_usec) == 4, "i386 timeval tv_usec");

struct Ia32Utsname {
  char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65];
};
static_assert(sizeof(Ia32Utsname) == 390, "i386 utsname size");
static_assert(offsetof(Ia32Utsname, machine) == 260, "i386 utsname machine");
static_assert(offsetof(lx_linux_dirent64, d_name) == 19, "dirent64 d_name");
static_assert(sizeof(lx_statx) == 256, "statx size");
static_assert(offsetof(lx_statx, stx_mtime) == 112, "statx stx_mtime");

// True when [addr, addr + aligned len) stays below 4 GiB (len 0 is left to the LKD handler).
bool RangeBelow4G(uint64_t Addr, uint64_t RawLen) {
  if (!RawLen) return true;
  uint64_t Len = (RawLen + 4095) & ~4095ULL;
  return Addr <= IA32_TASK_SIZE && Len <= IA32_TASK_SIZE - Addr;
}

uint64_t SignExtend32(int64_t V) {
  return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(V)));
}

uint64_t SignExtendArg(uint32_t V) {
  return SignExtend32(static_cast<int32_t>(V));
}

bool MapIa32Syscall(uint32_t Nr, uint32_t& Mapped) {
  switch (Nr) {
  case 0: Mapped = 219; return true;   // restart_syscall
  case 1: Mapped = 60; return true;    // exit
  case 3: Mapped = 0; return true;     // read
  case 4: Mapped = 1; return true;     // write
  case 5: Mapped = 2; return true;     // open
  case 6: Mapped = 3; return true;     // close
  case 10: Mapped = 87; return true;   // unlink
  case 13: Mapped = 201; return true;  // time
  case 19: Mapped = 8; return true;    // lseek
  case 20: Mapped = 39; return true;   // getpid
  case 26: Mapped = 101; return true;  // ptrace (compat layouts in LKD)
  case 27: Mapped = 37; return true;   // alarm
  case 29: Mapped = 34; return true;   // pause
  case 55: Mapped = 72; return true;   // fcntl (compat_sys_fcntl64, as fcntl64)
  case 144: Mapped = 26; return true;  // msync
  case 150: Mapped = 149; return true; // mlock
  case 151: Mapped = 150; return true; // munlock
  case 218: Mapped = 27; return true;  // mincore
  case 241: Mapped = 203; return true; // sched_setaffinity (compat cpumask words: the same bytes)
  case 395: Mapped = 29; return true;  // shmget
  case 396: Mapped = 31; return true;  // shmctl (IPC_RMID only: the structures differ)
  case 397: Mapped = 30; return true;  // shmat (the address stays below 4 GiB)
  case 398: Mapped = 67; return true;  // shmdt
  case 33: Mapped = 21; return true;   // access
  case 41: Mapped = 32; return true;   // dup
  case 45: Mapped = 12; return true;   // brk
  case 54: Mapped = 16; return true;   // ioctl (Ia32IoctlPasses)
  case 63: Mapped = 33; return true;   // dup2
  case 77: Mapped = 98; return true;   // getrusage
  case 78: Mapped = 96; return true;   // gettimeofday
  case 85: Mapped = 89; return true;   // readlink
  case 91: Mapped = 11; return true;   // munmap
  case 122: Mapped = 63; return true;  // uname
  case 125: Mapped = 10; return true;  // mprotect
  case 140: Mapped = 8; return true;   // _llseek -> lseek + 32-bit result write
  case 145: Mapped = 19; return true;  // readv (i386 iovec)
  case 146: Mapped = 20; return true;  // writev (i386 iovec)
  case 162: Mapped = 35; return true;  // nanosleep (32-bit timespec)
  case 163: Mapped = 25; return true;  // mremap
  case 180: Mapped = 17; return true;  // pread64 (offset low, high)
  case 181: Mapped = 18; return true;  // pwrite64 (offset low, high)
  case 183: Mapped = 79; return true;  // getcwd
  case 192: Mapped = 9; return true;   // mmap2
  case 194: Mapped = 77; return true;  // ftruncate64 (length low, high)
  case 195: Mapped = 262; return true; // stat64 -> newfstatat
  case 196: Mapped = 262; return true; // lstat64 -> newfstatat
  case 197: Mapped = 5; return true;   // fstat64 -> fstat
  case 199: Mapped = 102; return true; // getuid32
  case 200: Mapped = 104; return true; // getgid32
  case 201: Mapped = 107; return true; // geteuid32
  case 202: Mapped = 108; return true; // getegid32
  case 220: Mapped = 217; return true; // getdents64
  case 221: Mapped = 72; return true;  // fcntl64
  case 252: Mapped = 231; return true; // exit_group
  case 265: Mapped = 228; return true; // clock_gettime (32-bit timespec)
  case 295: Mapped = 257; return true; // openat
  case 300: Mapped = 262; return true; // fstatat64 -> newfstatat
  case 356: Mapped = 319; return true; // memfd_create
  case 383: Mapped = 332; return true; // statx
  case 403: Mapped = 228; return true; // clock_gettime64 (64-bit timespec)
  case 2: Mapped = 57; return true; // fork
  case 7: Mapped = 61; return true; // waitpid -> wait4
  case 9: Mapped = 86; return true; // link
  case 11: Mapped = 59; return true; // execve (32-bit argv/envp)
  case 12: Mapped = 80; return true; // chdir
  case 15: Mapped = 90; return true; // chmod
  case 37: Mapped = 62; return true; // kill
  case 38: Mapped = 82; return true; // rename
  case 39: Mapped = 83; return true; // mkdir
  case 40: Mapped = 84; return true; // rmdir
  case 42: Mapped = 22; return true; // pipe
  case 57: Mapped = 109; return true; // setpgid
  case 60: Mapped = 95; return true; // umask
  case 64: Mapped = 110; return true; // getppid
  case 65: Mapped = 111; return true; // getpgrp
  case 66: Mapped = 112; return true; // setsid
  case 83: Mapped = 88; return true; // symlink
  case 114: Mapped = 61; return true; // wait4
  case 119: Mapped = 15; return true; // sigreturn
  case 120: Mapped = 56; return true; // clone (i386 argument order)
  case 132: Mapped = 121; return true; // getpgid
  case 133: Mapped = 81; return true; // fchdir
  case 147: Mapped = 124; return true; // getsid
  case 168: Mapped = 7; return true; // poll
  case 173: Mapped = 15; return true; // rt_sigreturn
  case 174: Mapped = 13; return true; // rt_sigaction (i386 struct)
  case 175: Mapped = 14; return true; // rt_sigprocmask
  case 176: Mapped = 127; return true; // rt_sigpending
  case 179: Mapped = 130; return true; // rt_sigsuspend
  case 186: Mapped = 131; return true; // sigaltstack (i386 stack_t)
  case 190: Mapped = 58; return true; // vfork
  case 191: Mapped = 97; return true; // ugetrlimit
  case 205: Mapped = 115; return true; // getgroups32
  case 213: Mapped = 105; return true; // setuid32
  case 214: Mapped = 106; return true; // setgid32
  case 224: Mapped = 186; return true; // gettid
  case 238: Mapped = 200; return true; // tkill
  case 239: Mapped = 40; return true; // sendfile64
  case 258: Mapped = 218; return true; // set_tid_address
  case 270: Mapped = 234; return true; // tgkill
  case 296: Mapped = 258; return true; // mkdirat
  case 301: Mapped = 263; return true; // unlinkat
  case 302: Mapped = 264; return true; // renameat
  case 303: Mapped = 265; return true; // linkat
  case 304: Mapped = 266; return true; // symlinkat
  case 305: Mapped = 267; return true; // readlinkat
  case 306: Mapped = 268; return true; // fchmodat
  case 307: Mapped = 269; return true; // faccessat
  case 330: Mapped = 292; return true; // dup3
  case 331: Mapped = 293; return true; // pipe2
  case 340: Mapped = 302; return true; // prlimit64
  case 353: Mapped = 316; return true; // renameat2
  case 355: Mapped = 318; return true; // getrandom
  case 407: Mapped = 230; return true; // clock_nanosleep_time64
  case 439: Mapped = 439; return true; // faccessat2
  case 94: Mapped = 91; return true; // fchmod
  case 226: Mapped = 188; return true; // setxattr
  case 227: Mapped = 189; return true; // lsetxattr
  case 228: Mapped = 190; return true; // fsetxattr
  case 229: Mapped = 191; return true; // getxattr
  case 230: Mapped = 192; return true; // lgetxattr
  case 231: Mapped = 193; return true; // fgetxattr
  case 232: Mapped = 194; return true; // listxattr
  case 233: Mapped = 195; return true; // llistxattr
  case 234: Mapped = 196; return true; // flistxattr
  case 235: Mapped = 197; return true; // removexattr
  case 236: Mapped = 198; return true; // lremovexattr
  case 237: Mapped = 199; return true; // fremovexattr
  case 48: Mapped = 13; return true; // signal
  case 67: Mapped = 13; return true; // sigaction (old)
  case 72: Mapped = 130; return true; // sigsuspend (mask by value)
  case 73: Mapped = 127; return true; // sigpending
  case 116: Mapped = 99; return true; // sysinfo
  case 126: Mapped = 14; return true; // sigprocmask
  case 177: Mapped = 128; return true; // rt_sigtimedwait (32-bit timespec)
  case 268: Mapped = 137; return true; // statfs64
  case 269: Mapped = 138; return true; // fstatfs64
  case 284: Mapped = 247; return true; // waitid
  case 320: Mapped = 280; return true; // utimensat (32-bit timespec)
  case 322: Mapped = 283; return true; // timerfd_create
  case 325: Mapped = 286; return true; // timerfd_settime32
  case 326: Mapped = 287; return true; // timerfd_gettime32
  case 410: Mapped = 287; return true; // timerfd_gettime64
  case 411: Mapped = 286; return true; // timerfd_settime64
  case 412: Mapped = 280; return true; // utimensat_time64
  case 421: Mapped = 128; return true; // rt_sigtimedwait_time64
  case 118: Mapped = 74; return true; // fsync
  case 93: Mapped = 77; return true; // ftruncate
  case 142: Mapped = 23; return true; // _newselect (32-bit fd_set words and timeval)
  case 148: Mapped = 75; return true; // fdatasync
  case 158: Mapped = 24; return true; // sched_yield
  case 172: Mapped = 157; return true; // prctl
  case 219: Mapped = 28; return true; // madvise
  case 240: Mapped = 202; return true; // futex (32-bit timespec)
  case 242: Mapped = 204; return true; // sched_getaffinity
  case 267: Mapped = 230; return true; // clock_nanosleep (32-bit timespec)
  case 254: Mapped = 213; return true; // epoll_create
  case 255: Mapped = 233; return true; // epoll_ctl
  case 256: Mapped = 232; return true; // epoll_wait
  case 308: Mapped = 270; return true; // pselect6
  case 309: Mapped = 271; return true; // ppoll
  case 311: Mapped = 273; return true; // set_robust_list (i386 head)
  case 319: Mapped = 281; return true; // epoll_pwait
  case 323: Mapped = 284; return true; // eventfd
  case 328: Mapped = 290; return true; // eventfd2
  case 329: Mapped = 291; return true; // epoll_create1
  case 337: Mapped = 299; return true; // recvmmsg
  case 345: Mapped = 307; return true; // sendmmsg
  case 359: Mapped = 41; return true; // socket
  case 360: Mapped = 53; return true; // socketpair
  case 361: Mapped = 49; return true; // bind
  case 362: Mapped = 42; return true; // connect
  case 363: Mapped = 50; return true; // listen
  case 364: Mapped = 288; return true; // accept4
  case 365: Mapped = 55; return true; // getsockopt
  case 366: Mapped = 54; return true; // setsockopt
  case 367: Mapped = 51; return true; // getsockname
  case 368: Mapped = 52; return true; // getpeername
  case 369: Mapped = 44; return true; // sendto
  case 370: Mapped = 46; return true; // sendmsg
  case 371: Mapped = 45; return true; // recvfrom
  case 372: Mapped = 47; return true; // recvmsg
  case 373: Mapped = 48; return true; // shutdown
  case 375: Mapped = 324; return true; // membarrier
  case 406: Mapped = 229; return true; // clock_getres_time64
  case 413: Mapped = 270; return true; // pselect6_time64
  case 414: Mapped = 271; return true; // ppoll_time64
  case 417: Mapped = 299; return true; // recvmmsg_time64
  case 422: Mapped = 202; return true; // futex_time64
  case 441: Mapped = 441; return true; // epoll_pwait2
  default: return false;
  }
}

bool UnsupportedFcntlCmd(uint32_t Cmd) {
  switch (Cmd) {
  case 5: case 6: case 7: // old i386 struct flock (not flock64)
  case 36: case 37: case 38:
    return true;
  default:
    return false;
  }
}

// Commands whose argument is the same on i386 (nothing, or an int), and the SIOC[GS]IF* range, whose compat_ifreq
// layouts LKD handles. Others are refused: their structures may differ.
bool Ia32IoctlPasses(uint32_t Cmd) {
  switch (Cmd) {
  case 0x5401: case 0x5413:           // TCGETS, TIOCGWINSZ
  case 0x5450: case 0x5451:           // FIONCLEX, FIOCLEX
  case 0x5421: case 0x5452:           // FIONBIO, FIOASYNC
  case 0x541b: case 0x5411:           // FIONREAD (SIOCINQ), TIOCOUTQ (SIOCOUTQ)
  case 0x8905:                        // SIOCATMARK
  // NTSYNC_IOC_*: fixed-width fields only, drivers/misc/ntsync.c has .compat_ioctl = compat_ptr_ioctl.
  case 0x40084e80: case 0xc0044e81: case 0xc0284e82: case 0xc0284e83: case 0x40084e84: case 0xc0084e85:
  case 0x40044e86: case 0x40084e87: case 0x80044e88: case 0x80044e89: case 0x80044e8a: case 0x80084e8b:
  case 0x80084e8c: case 0x80084e8d:
    return true;
  default:
    return Cmd >= 0x8910 && Cmd <= 0x8960;
  }
}

void WarnUnsupportedIoctl(uint32_t Cmd) {
  static std::mutex Mutex;
  static std::unordered_set<uint32_t> Seen;
  std::lock_guard<std::mutex> Lock(Mutex);
  if (Seen.insert(Cmd).second) {
    std::fprintf(stderr, "[fexdarwin] int80: unsupported ioctl cmd %#x\n", Cmd);
  }
}

void WarnUnimplemented(uint32_t Nr) {
  static std::mutex Mutex;
  static std::unordered_set<uint32_t> Seen;
  std::lock_guard<std::mutex> Lock(Mutex);
  if (Seen.insert(Nr).second) {
    std::fprintf(stderr, "[fexdarwin] int80: unimplemented nr %u\n", Nr);
  }
}

// LDT_empty and LDT_zero (asm/desc.h): either one clears the entry. Neither looks at lm or at the padding above it.
bool ClearsEntry(const lx_user_desc& D) {
  const uint32_t F = D.flags & (LX_USER_DESC_LM - 1);
  return D.base_addr == 0 && D.limit == 0 &&
         (F == 0 || F == (LX_USER_DESC_READ_EXEC_ONLY | LX_USER_DESC_SEG_NOT_PRESENT));
}

// tls_desc_okay: a descriptor that clears the entry, or a present 32-bit data or expand-down data segment (no 16-bit
// segment, no code).
bool TlsDescOkay(const lx_user_desc& D) {
  if (ClearsEntry(D)) return true;
  return (D.flags & LX_USER_DESC_SEG_32BIT) && LX_USER_DESC_CONTENTS(D.flags) <= 1 &&
         !(D.flags & LX_USER_DESC_SEG_NOT_PRESENT);
}

bool IsFree(const CPUState::gdt_segment& S) {
  static constexpr CPUState::gdt_segment Zero {};
  return memcmp(&S, &Zero, sizeof S) == 0;
}

// fill_ldt (asm/desc.h): a present user data descriptor of privilege 3, accessed. lm is never set: a TLS selector
// loaded into CS must not give 64-bit code.
void FillDescriptor(CPUState::gdt_segment* S, const lx_user_desc& D) {
  *S = {};
  CPUState::SetGDTBase(S, D.base_addr);
  CPUState::SetGDTLimit(S, D.limit & 0xF'FFFF);
  S->Type = ((D.flags & LX_USER_DESC_READ_EXEC_ONLY) ? 0 : 2) | (LX_USER_DESC_CONTENTS(D.flags) << 2) | 1;
  S->S = 1;
  S->DPL = 3;
  S->P = 1;
  S->AVL = (D.flags & LX_USER_DESC_USEABLE) ? 1 : 0;
  S->L = 0;
  S->D = (D.flags & LX_USER_DESC_SEG_32BIT) ? 1 : 0;
  S->G = (D.flags & LX_USER_DESC_LIMIT_IN_PAGES) ? 1 : 0;
}

// do_set_thread_area reloads DS, ES, FS and GS when they hold the changed entry's selector, so their bases follow the
// new descriptor. A cleared entry no longer loads: the kernel's fixup leaves the null selector and base 0 in the
// register (EX_TYPE_CLEAR_FS, asm_load_gs_index), loading __USER_DS first on processors whose null load keeps the base.
void ReloadSegments(CPUState& St, int Idx, const CPUState::gdt_segment& S, bool Cleared) {
  const uint16_t Selector = static_cast<uint16_t>((Idx << 3) | 3);
  const uint32_t Base = Cleared ? 0 : CPUState::CalculateGDTBase(S);
  auto Reload = [&](uint16_t& Sel, auto& Cached) {
    if (Sel != Selector) return;
    if (Cleared) Sel = 0;
    Cached = Base; // zero-extended for FS and GS, as a load in 64-bit mode does
  };
  Reload(St.ds_idx, St.ds_cached);
  Reload(St.es_idx, St.es_cached);
  Reload(St.fs_idx, St.fs_cached);
  Reload(St.gs_idx, St.gs_cached);
}

// do_set_thread_area for the calling thread: the descriptor is checked before an entry is allocated and its number
// written back.
int64_t SetThreadArea(GuestThread* T, uint32_t Ptr) {
  lx_user_desc D;
  if (lkd_user_read(Ptr, &D, sizeof D) != 0) return -LX_EFAULT;
  if (!TlsDescOkay(D)) return -LX_EINVAL;
  int Idx = static_cast<int32_t>(D.entry_number);
  if (Idx == -1) {
    for (int I = GDT_ENTRY_TLS_MIN; I <= GDT_ENTRY_TLS_MAX && Idx == -1; ++I) {
      if (IsFree(T->Gdt[I])) Idx = I;
    }
    if (Idx == -1) return -LX_ESRCH;
    const uint32_t Entry = static_cast<uint32_t>(Idx);
    if (lkd_user_write(Ptr + offsetof(lx_user_desc, entry_number), &Entry, sizeof Entry) != 0) return -LX_EFAULT;
  }
  if (Idx < GDT_ENTRY_TLS_MIN || Idx > GDT_ENTRY_TLS_MAX) return -LX_EINVAL;
  const bool Cleared = ClearsEntry(D);
  if (Cleared) {
    T->Gdt[Idx] = {};
  } else {
    FillDescriptor(&T->Gdt[Idx], D);
  }
  ReloadSegments(T->State->CurrentFrame->State, Idx, T->Gdt[Idx], Cleared);
  return 0;
}

// fill_user_desc: one TLS entry as set_thread_area takes it (an empty entry reads back as read_exec_only and
// seg_not_present).
lx_user_desc UserDesc(GuestThread* T, int Idx) {
  const auto& S = T->Gdt[Idx];
  lx_user_desc D {};
  D.entry_number = Idx;
  D.base_addr = CPUState::CalculateGDTBase(S);
  D.limit = CPUState::CalculateGDTLimit(S);
  D.flags = (S.D ? LX_USER_DESC_SEG_32BIT : 0) | (static_cast<uint32_t>(S.Type >> 2) << 1) |
            ((S.Type & 2) ? 0 : LX_USER_DESC_READ_EXEC_ONLY) | (S.G ? LX_USER_DESC_LIMIT_IN_PAGES : 0) |
            (S.P ? 0 : LX_USER_DESC_SEG_NOT_PRESENT) | (S.AVL ? LX_USER_DESC_USEABLE : 0) | (S.L ? LX_USER_DESC_LM : 0);
  return D;
}

// do_get_thread_area.
int64_t GetThreadArea(GuestThread* T, uint32_t Ptr) {
  lx_user_desc D;
  if (lkd_user_read(Ptr + offsetof(lx_user_desc, entry_number), &D.entry_number, sizeof D.entry_number) != 0) {
    return -LX_EFAULT;
  }
  const int Idx = static_cast<int32_t>(D.entry_number);
  if (Idx < GDT_ENTRY_TLS_MIN || Idx > GDT_ENTRY_TLS_MAX) return -LX_EINVAL;
  D = UserDesc(T, Idx);
  if (lkd_user_write(Ptr, &D, sizeof D) != 0) return -LX_EFAULT;
  return 0;
}
} // namespace

// The TLS entries of a thread for ptrace, as get_thread_area reads them (fill_user_desc), and their
// replacement by a tracer (set_tls_desc and the reload of the segment registers).
void Ia32GetTls(GuestThread* T, lx_user_desc Out[3]) {
  for (int I = 0; I < 3; ++I) Out[I] = UserDesc(T, GDT_ENTRY_TLS_MIN + I);
}

void Ia32SetTls(GuestThread* T, const lx_user_desc In[3]) {
  for (int I = 0; I < 3; ++I) {
    const int Idx = GDT_ENTRY_TLS_MIN + I;
    const bool Cleared = ClearsEntry(In[I]);
    if (Cleared) {
      T->Gdt[Idx] = {};
    } else {
      FillDescriptor(&T->Gdt[Idx], In[I]);
    }
    ReloadSegments(T->State->CurrentFrame->State, Idx, T->Gdt[Idx], Cleared);
  }
}

void ApplyIa32CloneTls(GuestThread* T) {
  lx_user_desc D;
  static_assert(sizeof D == sizeof T->CloneTls);
  memcpy(&D, T->CloneTls, sizeof D);
  const int Idx = static_cast<int32_t>(D.entry_number);
  const bool Cleared = ClearsEntry(D);
  if (Cleared) {
    T->Gdt[Idx] = {};
  } else {
    FillDescriptor(&T->Gdt[Idx], D);
  }
  ReloadSegments(T->State->CurrentFrame->State, Idx, T->Gdt[Idx], Cleared);
}

void ClearIa32TlsEntries(GuestThread* T) {
  for (int I = GDT_ENTRY_TLS_MIN; I <= GDT_ENTRY_TLS_MAX; ++I) T->Gdt[I] = {};
}

// The 32-bit ABI: number in eax (the upper half of rax is ignored), arguments in ebx, ecx, edx, esi, edi, ebp.
bool ServesIa32Syscall(const CPUState& St) {
  static_cast<void>(St);
  return true;
}

// socketcall(call, args): the i386 number of the direct system call and how many 32-bit arguments it takes
// (net/socket.c COMPAT_SYSCALL_DEFINE2(socketcall)). send and recv are sendto and recvfrom without an address.
constexpr struct {
  uint16_t Nr;
  uint8_t Args;
} SocketCalls[] = {
  {0, 0},    {359, 3}, {361, 3}, {362, 3}, {363, 2}, {364, 3}, {367, 3}, {368, 3}, {360, 4}, {369, 4}, {371, 4},
  {369, 6}, {371, 6}, {373, 2}, {366, 5}, {365, 5}, {370, 3}, {372, 3}, {364, 4}, {337, 5}, {345, 4},
};

void HandleIa32Syscall(GuestThread* T) {
  auto& St = T->State->CurrentFrame->State;
  uint32_t EntryNr = static_cast<uint32_t>(St.gregs[X::REG_RAX]); // what a restart puts back into eax
  // Linux reports RIP after the int instruction and orig_eax = the i386 number while the call runs (ptrace,
  // signal frames). A traced task stops here, before the number is translated (syscall_trace_enter).
  T->OrigRax = EntryNr;
  T->SyscallSetsRip = false;
  St.rip += 2; // past cd 80: FEXCore reports the #GP at the instruction
  int64_t TraceRet = 0;
  switch (lkd_ptrace_int80_enter(T->Task, &TraceRet)) {
  case -1: St.gregs[X::REG_RAX] = SignExtend32(-LX_EINTR); T->SyscallSetsRip = true; return; // killed in the stop
  case 1: EntryNr = static_cast<uint32_t>(T->OrigRax); break; // the tracer may have changed it
  case 2: // skipped by the tracer: the exit stop still happens
    lkd_ptrace_int80_exit(T->Task, &TraceRet);
    St.gregs[X::REG_RAX] = static_cast<uint64_t>(TraceRet);
    T->SyscallSetsRip = true;
    return;
  default: break;
  }
  uint32_t Nr = EntryNr;
  uint32_t A[6] = {
    static_cast<uint32_t>(St.gregs[X::REG_RBX]),
    static_cast<uint32_t>(St.gregs[X::REG_RCX]),
    static_cast<uint32_t>(St.gregs[X::REG_RDX]),
    static_cast<uint32_t>(St.gregs[X::REG_RSI]),
    static_cast<uint32_t>(St.gregs[X::REG_RDI]),
    static_cast<uint32_t>(St.gregs[X::REG_RBP]),
  };
  // A call that ends here, without lkd_syscall_int80, still makes its syscall-exit stop.
  auto Finish = [&](int64_t Ret) {
    lkd_ptrace_int80_exit(T->Task, &Ret);
    T->SyscallSetsRip = true;
    // The copies above may have opened guarded host pages, which LKD closes at the end of each of its system calls.
    if (!T->GuardStepping) fexdarwin_lkd_guard_close_all();
    if (G->Opt.Trace) {
      TraceLog("[fexdarwin] tid %d int $0x80 nr %u (%#x) = %lld\n", T->Tid, Nr, A[0], static_cast<long long>(Ret));
    }
    // The whole long, as regs->ax = ia32_sys_call(): an mmap address at or above 2 GiB is not sign-extended.
    St.gregs[X::REG_RAX] = static_cast<uint64_t>(Ret);
  };
  if (Nr == 102) { // socketcall(call, args): continue as the direct call
    const uint32_t Call = A[0], Args = A[1];
    if (Call < 1 || Call >= std::size(SocketCalls)) { Finish(-LX_EINVAL); return; }
    uint32_t V[6] = {};
    if (lkd_user_read(Args, V, SocketCalls[Call].Args * 4u) != 0) { Finish(-LX_EFAULT); return; }
    Nr = SocketCalls[Call].Nr;
    memcpy(A, V, sizeof A);
  }
  if (Nr == IA32_NR_set_thread_area || Nr == IA32_NR_get_thread_area) {
    Finish(Nr == IA32_NR_set_thread_area ? SetThreadArea(T, A[0]) : GetThreadArea(T, A[0]));
    return;
  }

  uint32_t Mapped = 0;
  if (Nr == IA32_NR_mmap) {
    // old_mmap(2): the six arguments are a 24-byte struct in memory.
    Ia32MmapArg Arg;
    if (lkd_user_read(A[0], &Arg, sizeof Arg) != 0) { Finish(-LX_EFAULT); return; }
    A[0] = Arg.addr; A[1] = Arg.len; A[2] = Arg.prot;
    A[3] = Arg.flags; A[4] = Arg.fd; A[5] = Arg.offset;
    Mapped = 9; // x86-64 mmap
  } else if (!MapIa32Syscall(Nr, Mapped)) {
    WarnUnimplemented(Nr);
    Finish(static_cast<int64_t>(SignExtend32(-LX_ENOSYS)));
    return;
  }
  // shmctl: compat_ipc_parse_version() takes IPC_64 (0x100) off; only IPC_RMID (0) has no structure.
  if (Nr == 396) {
    if ((A[1] & ~0x100u) != 0) {
      WarnUnimplemented(Nr);
      Finish(static_cast<int64_t>(SignExtend32(-LX_ENOSYS)));
      return;
    }
    A[1] = 0;
  }
  if ((Nr == 55 || Nr == 221) && UnsupportedFcntlCmd(A[1])) {
    WarnUnimplemented(Nr);
    Finish(static_cast<int64_t>(SignExtend32(-LX_ENOSYS)));
    return;
  }

  lkd_sysreq Rq{};
  Rq.nr = Mapped;
  Rq.ia32_nr = Nr;
  for (int I = 0; I < 6; ++I) Rq.a[I] = A[I];
  if (Nr == 396) Rq.a[2] = 0; // IPC_RMID reads no buffer
  bool IsLlseek = false;
  uint32_t LlseekPtr = 0;
  switch (Nr) {
  case 3: case 4: case 6: case 295: // read, write, close, openat: fd/dirfd
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 19: // lseek: fd, offset
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = SignExtendArg(A[1]);
    break;
  case 90: case 192: { // mmap (args in struct), mmap2 (offset in 4096-byte units)
    const uint64_t Flags = A[3];
    if (Flags & (IA32_MAP_FIXED | IA32_MAP_FIXED_NOREPLACE)) {
      if (!RangeBelow4G(A[0], A[1])) { Finish(-LX_ENOMEM); return; }
    }
    Rq.a[4] = SignExtendArg(A[4]);
    Rq.a[5] = Nr == 192 ? static_cast<uint64_t>(A[5]) * 4096 : static_cast<uint64_t>(A[5]);
    break;
  }
  case 91: // munmap: addr + len must not overflow 4 GiB
    if (!RangeBelow4G(A[0], A[1])) { Finish(-LX_EINVAL); return; }
    break;
  case 125: // mprotect: addr + len must not overflow 4 GiB
    if ((A[0] & 4095) == 0 && !RangeBelow4G(A[0], A[1])) { Finish(-LX_ENOMEM); return; }
    break;
  case 163: { // mremap: old and new ranges must not overflow 4 GiB
    if (!RangeBelow4G(A[0], A[1])) { Finish(-LX_EINVAL); return; }
    if ((A[3] & IA32_MREMAP_FIXED) && !RangeBelow4G(A[4], A[2])) { Finish(-LX_EINVAL); return; }
    break;
  }
  case 41: // dup: fd
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 54: { // ioctl
    const uint32_t Cmd = A[1];
    // FS_IOC32_GETFLAGS and FS_IOC_GETFLAGS encode different long sizes,
    // but the filesystem handler writes exactly one int for either ABI.
    if (Cmd == 0x80046601u) Rq.a[1] = 0x80086601u;
    else if (!Ia32IoctlPasses(Cmd)) {
      WarnUnsupportedIoctl(Cmd);
      Finish(-LX_ENOTTY);
      return;
    }
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  }
  case 26: // ptrace(request, pid, addr, data): request and pid are signed
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = SignExtendArg(A[1]);
    break;
  case 63: // dup2: oldfd, newfd
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = SignExtendArg(A[1]);
    break;
  case 85: // readlink: bufsiz is a signed int
    Rq.a[2] = SignExtendArg(A[2]);
    break;
  case 140: // _llseek(fd, offset_high, offset_low, result, whence)
    IsLlseek = true;
    LlseekPtr = A[3];
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = (static_cast<uint64_t>(A[1]) << 32) | A[2];
    Rq.a[2] = A[4];
    break;
  case 145: case 146: // readv/writev: fd (iov handled as iovec32 in LKD)
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 180: case 181: // pread64/pwrite64: offset is low then high
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[3] = static_cast<uint64_t>(A[3]) | (static_cast<uint64_t>(A[4]) << 32);
    Rq.a[4] = 0;
    break;
  case 194: // ftruncate64(fd, length_low, length_high)
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = static_cast<uint64_t>(A[1]) | (static_cast<uint64_t>(A[2]) << 32);
    Rq.a[2] = 0;
    break;
  case 195: // stat64(path, buf) -> newfstatat(AT_FDCWD, path, buf, 0)
    Rq.a[0] = static_cast<uint64_t>(static_cast<int64_t>(-100));
    Rq.a[1] = A[0];
    Rq.a[2] = A[1];
    Rq.a[3] = 0;
    break;
  case 196: // lstat64(path, buf) -> newfstatat(AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW)
    Rq.a[0] = static_cast<uint64_t>(static_cast<int64_t>(-100));
    Rq.a[1] = A[0];
    Rq.a[2] = A[1];
    Rq.a[3] = 0x100;
    break;
  case 197: // fstat64(fd, buf)
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = A[1];
    break;
  case 199: case 200: case 201: case 202: // getuid32/getgid32/geteuid32/getegid32
    break;
  case 220: // getdents64(fd, dirp, count)
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 55: case 221: { // fcntl, fcntl64: fd; F_GETLK64/F_SETLK64/F_SETLKW64 -> F_GETLK/F_SETLK/F_SETLKW (flock64 in LKD)
    Rq.a[0] = SignExtendArg(A[0]);
    if (A[1] == 12) Rq.a[1] = 5;
    else if (A[1] == 13) Rq.a[1] = 6;
    else if (A[1] == 14) Rq.a[1] = 7;
    break;
  }
  case 300: // fstatat64(dirfd, path, buf, flags)
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = A[1];
    Rq.a[2] = A[2];
    Rq.a[3] = A[3];
    break;
  case 383: // statx(dirfd, path, flags, mask, buf)
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = A[1];
    Rq.a[2] = A[2];
    Rq.a[3] = A[3];
    Rq.a[4] = A[4];
    break;
  case 265: case 403: // clock_gettime/clock_gettime64: clock id and pointer
    break;
  case 118: case 148: case 255: case 256: case 319: case 337: case 345: case 361: case 362: case 363: case 364: case 365:
  case 366: case 367: case 368: case 369: case 370: case 371: case 372: case 373: case 417: case 441: case 93:
    Rq.a[0] = SignExtendArg(A[0]); // a descriptor first
    break;
  case 269: case 320: case 325: case 326: case 410: case 411: case 412: // a descriptor first
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 228: case 231: case 234: case 237: // f*xattr: a descriptor first
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 241: case 395: case 396: case 397: // a pid, key or shm id first
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 94: // fchmod
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 284: // waitid(which, pid, infop, options, rusage)
    Rq.a[1] = SignExtendArg(A[1]);
    break;
  case 77: // getrusage(who, ...), including RUSAGE_CHILDREN (-1)
  case 242: // sched_getaffinity(pid, ...)
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 7: // waitpid(pid, status, options)
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[3] = 0;
    break;
  case 37: case 114: case 132: case 133: case 147: case 238: case 296: case 301: case 305: case 306: case 307: case 340:
  case 439: // a pid or a directory fd first
    Rq.a[0] = SignExtendArg(A[0]);
    break;
  case 57: case 239: case 270: case 330: // two pids or descriptors first
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[1] = SignExtendArg(A[1]);
    break;
  case 302: case 303: case 353: // two directory fds: first and third argument
    Rq.a[0] = SignExtendArg(A[0]);
    Rq.a[2] = SignExtendArg(A[2]);
    break;
  case 304: // symlinkat(target, newdirfd, linkpath)
    Rq.a[1] = SignExtendArg(A[1]);
    break;
  case 168: // poll: timeout is a signed int
    Rq.a[2] = SignExtendArg(A[2]);
    break;
  case 120: { // clone(flags, stack, ptid, tls, ctid); LKD takes (flags, stack, ptid, ctid, tls)
    constexpr uint32_t CloneSetTls = 0x80000;
    Rq.a[3] = A[4];
    Rq.a[4] = 0;
    if (A[0] & CloneSetTls) {
      // tls is a user_desc for a 32-bit call: the engine installs it in the child (do_set_thread_area, which does not
      // allocate an entry here).
      lx_user_desc D;
      if (lkd_user_read(A[3], &D, sizeof D) != 0) { Finish(-LX_EFAULT); return; }
      const int Idx = static_cast<int32_t>(D.entry_number);
      if (!TlsDescOkay(D) || Idx < GDT_ENTRY_TLS_MIN || Idx > GDT_ENTRY_TLS_MAX) { Finish(-LX_EINVAL); return; }
      memcpy(T->CloneTls, &D, sizeof D);
      T->HasCloneTls = true;
      Rq.a[0] = A[0] & ~CloneSetTls;
    }
    break;
  }
  default:
    break;
  }

  for (int I = 0; I < 6; ++I) T->SysArgs[I] = Rq.a[I];
  int64_t Rax = 0;
  if (Nr == 119 || Nr == 173) T->Ia32Sigreturn = Nr;
  const lkd_disp D = lkd_syscall_int80(T->Task, &Rq, &Rax);
  T->Ia32Sigreturn = 0;
  // The child of a fork continues here in its own process; a thread got its TLS entry in SpawnThread.
  if (T->HasCloneTls && D == LKD_RETURN && Rax == 0) ApplyIa32CloneTls(T);
  T->HasCloneTls = false;
  switch (D) {
  case LKD_RETURN:
    if (IsLlseek && Rax >= 0) {
      const uint64_t Off = static_cast<uint64_t>(Rax);
      const int W = lkd_user_write(LlseekPtr, &Off, sizeof Off);
      if (!T->GuardStepping) fexdarwin_lkd_guard_close_all();
      St.gregs[X::REG_RAX] = SignExtend32(W ? -LX_EFAULT : 0);
    } else {
      St.gregs[X::REG_RAX] = static_cast<uint64_t>(Rax);
    }
    break;
  case LKD_CONTEXT_REPLACED:
    break;
  case LKD_RESTART:
    St.rip -= 2;
    St.gregs[X::REG_RAX] = Rax == 219 ? 0 : static_cast<uint64_t>(EntryNr);
    break;
  case LKD_EXIT_THREAD:
  case LKD_EXIT_GROUP:
    EndGuestThread(T);
  }
  T->SyscallSetsRip = true; // RIP is final
}
