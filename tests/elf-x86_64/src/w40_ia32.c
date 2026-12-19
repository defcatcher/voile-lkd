// Witness: the i386 int $0x80 ABI served by fexdarwin in a 64-bit process. Calls go through int $0x80 with 32-bit
// arguments in ebx, ecx, edx, esi, edi, ebp and data below 4 GiB (build with EXEC=1). Covers getpid, memfd_create,
// write, lseek, read, mmap2 (including a one-page offset), munmap, close, errors and an unknown syscall number.
// Then Wine's Syscall User Dispatch is turned on for every syscall outside a page at 0x700100000000, while int $0x80
// from the launcher's own image must still be served. Linux guest only: no WITNESS_HOSTED build.
#include "rt.h"

// int $0x80 with the i386 register convention: eax = nr, ebx, ecx, edx, esi, edi, ebp = arguments. The result is
// sign-extended from eax. The sixth argument is on the caller's stack at entry (8(%rsp)).
i64 ia32_6(u32 nr, u32 a0, u32 a1, u32 a2, u32 a3, u32 a4, u32 a5);
__asm__(
  ".text\n"
  ".globl ia32_6\n"
  "ia32_6:\n"
  "  push %rbp\n"
  "  push %rbx\n"
  "  mov %edi, %eax\n"
  "  mov %esi, %ebx\n"
  "  mov %edx, %r11d\n"       // a1
  "  mov %ecx, %edx\n"        // a2
  "  mov %r11d, %ecx\n"       // a1
  "  mov %r8d, %esi\n"        // a3
  "  mov %r9d, %edi\n"        // a4
  "  mov 24(%rsp), %ebp\n"    // a5
  "  int $0x80\n"
  "  movslq %eax, %rax\n"
  "  pop %rbx\n"
  "  pop %rbp\n"
  "  ret\n");

enum {
  IA32_read_ = 3, IA32_write_ = 4, IA32_close_ = 6, IA32_lseek_ = 19, IA32_getpid_ = 20,
  IA32_munmap_ = 91, IA32_mmap2_ = 192, IA32_memfd_create_ = 356,
};

#define EBADF_ 9
#define EFAULT_ 14
#define ENOSYS_ 38
#define SYS_prctl_ 157
#define SUD_OFFSET_ 0x700100000000ULL
#define SUD_LEN_ 0x1000ULL
#define PROT_RW_ 3
#define PROT_RX_ 5
#define MAP_PRIVATE_ 0x02
#define MAP_FIXED_ 0x10
#define MAP_ANONYMOUS_ 0x20
#define MAP_SHARED_ 0x01

// All int $0x80 pointers must fit in 32 bits: globals below 4 GiB with EXEC=1.
static char page1[4096];
static char page2[4096];
static char rbuf[4096];
static const char memname[] = "w40_ia32";

// Dismantles Syscall User Dispatch from inside the region the prctl call allows. Code:
//   mov eax, 157; mov edi, 59; xor esi, esi; xor edx, edx; xor r10d, r10d; xor r8d, r8d; syscall; ret
static const u8 sud_disable[] = {
  0xb8, 0x9d, 0x00, 0x00, 0x00, // mov eax, __NR_prctl
  0xbf, 0x3b, 0x00, 0x00, 0x00, // mov edi, PR_SET_SYSCALL_USER_DISPATCH
  0x31, 0xf6,                   // xor esi, esi (PR_SYS_DISPATCH_OFF)
  0x31, 0xd2,                   // xor edx, edx
  0x45, 0x31, 0xd2,             // xor r10d, r10d
  0x45, 0x31, 0xc0,             // xor r8d, r8d
  0x0f, 0x05,                   // syscall
  0xc3,                         // ret
};

static int same_bytes(const char* a, const char* b, u64 n) {
  for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
  return 1;
}

static int run(void) {
  puts_("w40_ia32: int $0x80 system calls and Syscall User Dispatch bypass\n");
  checkb("the witness data is below 4 GiB (EXEC=1)",
         (u64)page1 < (1ull << 32) && (u64)page2 < (1ull << 32) &&
         (u64)rbuf < (1ull << 32) && (u64)memname < (1ull << 32));

  for (u64 i = 0; i < 4096; i++) {
    page1[i] = (char)('a' + (i % 26));
    page2[i] = (char)('A' + (i % 26));
  }
  memset(rbuf, 0, sizeof rbuf);

  i64 pid = sys0(SYS_getpid);
  i64 pid80 = ia32_6(IA32_getpid_, 0, 0, 0, 0, 0, 0);
  check64("int $0x80 getpid equals syscall getpid", (u64)pid80, (u64)pid);

  i64 fd = ia32_6(IA32_memfd_create_, (u32)(u64)memname, 2, 0, 0, 0, 0); // MFD_ALLOW_SEALING
  checkb("int $0x80 memfd_create with flags 2 returns an fd", fd >= 0);

  i64 wr = ia32_6(IA32_write_, (u32)fd, (u32)(u64)page1, 4096, 0, 0, 0);
  check64("int $0x80 write returns 4096", (u64)wr, 4096);

  i64 sk = ia32_6(IA32_lseek_, (u32)fd, 0, 0, 0, 0, 0); // SEEK_SET
  check64("int $0x80 lseek(fd, 0, SEEK_SET) returns 0", (u64)sk, 0);

  i64 rd = ia32_6(IA32_read_, (u32)fd, (u32)(u64)rbuf, 4096, 0, 0, 0);
  check64("int $0x80 read returns 4096", (u64)rd, 4096);
  checkb("int $0x80 read gives the same contents", same_bytes(rbuf, page1, 4096));

  i64 sk2 = ia32_6(IA32_lseek_, (u32)fd, 4096, 0, 0, 0, 0); // SEEK_SET
  check64("int $0x80 lseek(fd, 4096, SEEK_SET) returns 4096", (u64)sk2, 4096);
  i64 wr2 = ia32_6(IA32_write_, (u32)fd, (u32)(u64)page2, 4096, 0, 0, 0);
  check64("int $0x80 write of the second page returns 4096", (u64)wr2, 4096);
  i64 sk3 = ia32_6(IA32_lseek_, (u32)fd, (u32)-8192, 2, 0, 0, 0); // SEEK_END, signed offset
  check64("int $0x80 lseek with a negative offset returns 0", (u64)sk3, 0);

  i64 m1 = ia32_6(IA32_mmap2_, 0, 4096, PROT_RW_, MAP_SHARED_, (u32)fd, 0);
  checkb("int $0x80 mmap2 MAP_SHARED gives an address below 4 GiB",
         m1 > 0 && (u64)m1 < (1ull << 32));
  checkb("int $0x80 mmap2 offset 0 has the written contents",
         m1 > 0 && (u64)m1 < (1ull << 32) && same_bytes((const char*)(u64)m1, page1, 4096));

  i64 m2 = ia32_6(IA32_mmap2_, 0, 4096, PROT_RW_, MAP_SHARED_, (u32)fd, 1);
  checkb("int $0x80 mmap2 with offset 1 page gives an address below 4 GiB",
         m2 > 0 && (u64)m2 < (1ull << 32));
  checkb("int $0x80 mmap2 with offset 1 page has the second page's contents",
         m2 > 0 && (u64)m2 < (1ull << 32) && same_bytes((const char*)(u64)m2, page2, 4096));

  i64 u1 = ia32_6(IA32_munmap_, (u32)m1, 4096, 0, 0, 0, 0);
  i64 u2 = ia32_6(IA32_munmap_, (u32)m2, 4096, 0, 0, 0, 0);
  check64("int $0x80 munmap returns 0 for both mappings", (u64)(u1 | u2), 0);

  i64 cl = ia32_6(IA32_close_, (u32)fd, 0, 0, 0, 0, 0);
  check64("int $0x80 close returns 0", (u64)cl, 0);
  check64("int $0x80 close(-1) = -EBADF",
          (u64)ia32_6(IA32_close_, (u32)-1, 0, 0, 0, 0, 0), (u64)(i64)-EBADF_);
  check64("int $0x80 write with a bad pointer = -EFAULT",
          (u64)ia32_6(IA32_write_, 1, 1, 1, 0, 0, 0), (u64)(i64)-EFAULT_);
  check64("int $0x80 number 9999 = -ENOSYS",
          (u64)ia32_6(9999, 0, 0, 0, 0, 0, 0), (u64)(i64)-ENOSYS_);

  // Syscall User Dispatch: put a tiny syscall stub in the allowed page so that dispatch can be turned off again.
  void* const stub = (void*)SUD_OFFSET_;
  i64 mp = sys6(SYS_mmap, (i64)(u64)stub, (i64)SUD_LEN_, 7, MAP_PRIVATE_ | MAP_FIXED_ | MAP_ANONYMOUS_, -1, 0);
  check64("map the Syscall User Dispatch allowed page", (u64)mp, (u64)SUD_OFFSET_);
  memcpy(stub, sud_disable, sizeof sud_disable);
  i64 prt = sys3(SYS_mprotect, (i64)(u64)stub, (i64)SUD_LEN_, PROT_RX_);
  check64("make the Syscall User Dispatch allowed page executable", (u64)prt, 0);

  i64 sud = sys6(SYS_prctl_, 59, 1, (i64)SUD_OFFSET_, (i64)SUD_LEN_, 0, 0);
  i64 pid_sud = ia32_6(IA32_getpid_, 0, 0, 0, 0, 0, 0);
  i64 off = ((i64 (*)(void))stub)();
  check64("prctl(PR_SET_SYSCALL_USER_DISPATCH, ON, ...) succeeds", (u64)sud, 0);
  check64("int $0x80 getpid still returns the pid with Syscall User Dispatch on", (u64)pid_sud, (u64)pid);
  check64("Syscall User Dispatch is turned off from its allowed page", (u64)off, 0);

  return finish("w40_ia32");
}

__attribute__((used, noreturn)) static void start_c(u64* initial_sp) {
  (void)initial_sp;
  exit_group(run());
  __builtin_unreachable();
}
__asm__(".text\n.globl _start\n_start:\n\txor %ebp,%ebp\n\tmov %rsp,%rdi\n\tand $-16,%rsp\n\tcall start_c\n\thlt\n");
