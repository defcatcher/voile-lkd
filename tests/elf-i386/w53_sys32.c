// Witness: stage 1a memory and TLS through int $0x80 in a static 32-bit ELF.
// Covers brk, old mmap (90, arguments in a structure), mmap2 (offset in 4096-byte units), munmap,
// mprotect, mremap, set_thread_area/get_thread_area and %gs access, errors, addr + len overflow and
// that every returned address is below 4 GiB. Unknown calls return -ENOSYS.
// Built with zig cc -target x86-linux-musl, -nostdlib, static, no PIE.
#include <stddef.h>
#include <stdint.h>

#define SYS_read 3
#define SYS_write 4
#define SYS_open 5
#define SYS_close 6
#define SYS_lseek 19
#define SYS_brk 45
#define SYS_mmap 90
#define SYS_munmap 91
#define SYS_mprotect 125
#define SYS_mremap 163
#define SYS_mmap2 192
#define SYS_set_thread_area 243
#define SYS_get_thread_area 244
#define SYS_exit_group 252

#define LX_EINVAL 22
#define LX_EFAULT 14
#define LX_ENOMEM 12
#define LX_EBADF 9
#define LX_ENOSYS 38

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000
#define MREMAP_MAYMOVE 1
#define MREMAP_FIXED 2

struct ia32_mmap_arg {
  uint32_t addr, len, prot, flags, fd, offset;
};
_Static_assert(sizeof(struct ia32_mmap_arg) == 24, "mmap_arg_struct size");
_Static_assert(offsetof(struct ia32_mmap_arg, len) == 4, "mmap_arg_struct.len");
_Static_assert(offsetof(struct ia32_mmap_arg, flags) == 12, "mmap_arg_struct.flags");
_Static_assert(offsetof(struct ia32_mmap_arg, fd) == 16, "mmap_arg_struct.fd");
_Static_assert(offsetof(struct ia32_mmap_arg, offset) == 20, "mmap_arg_struct.offset");

struct user_desc {
  uint32_t entry_number;
  uint32_t base_addr;
  uint32_t limit;
  uint32_t flags;
};
_Static_assert(sizeof(struct user_desc) == 16, "user_desc size");
_Static_assert(offsetof(struct user_desc, base_addr) == 4, "user_desc.base_addr");
_Static_assert(offsetof(struct user_desc, flags) == 12, "user_desc.flags");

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

static inline uint32_t ulen(const char* s) { uint32_t n = 0; while (s[n]) n++; return n; }
static inline void puts_(const char* s) { sys3(SYS_write, 1, (uint32_t)(uintptr_t)s, ulen(s)); }
static inline void put_dec(int32_t v) {
  char b[16];
  int i = 15;
  b[i] = 0;
  uint32_t u = v < 0 ? (uint32_t)(-v) : (uint32_t)v;
  if (!u) b[--i] = '0';
  while (u) { b[--i] = (char)('0' + (u % 10)); u /= 10; }
  if (v < 0) b[--i] = '-';
  sys3(SYS_write, 1, (uint32_t)(uintptr_t)(b + i), (uint32_t)(15 - i));
}
static inline void put_hex32(uint32_t v) {
  static const char h[] = "0123456789abcdef";
  char b[8];
  for (int i = 0; i < 8; i++) b[i] = h[(v >> (28 - 4 * i)) & 15];
  sys3(SYS_write, 1, (uint32_t)(uintptr_t)b, 8);
}

static int g_total, g_fail;
static void check(const char* what, int cond) {
  g_total++;
  if (cond) {
    puts_("ok   ");
    puts_(what);
    puts_("\n");
  } else {
    g_fail++;
    puts_("FAIL ");
    puts_(what);
    puts_("\n");
  }
}
static void check_eq(const char* what, int32_t got, int32_t want) {
  g_total++;
  if (got == want) {
    puts_("ok   ");
    puts_(what);
    puts_("\n");
  } else {
    g_fail++;
    puts_("FAIL ");
    puts_(what);
    puts_(" got=");
    put_dec(got);
    puts_(" want=");
    put_dec(want);
    puts_("\n");
  }
}
static inline int is_ok(uint32_t a) { return a >= 0x1000u && a < 0xfffff000u; }
static inline int is_errno(int32_t r, int e) { return r == -e; }

void* memset(void* d, int c, size_t n) {
  volatile unsigned char* p = (volatile unsigned char*)d;
  for (size_t i = 0; i < n; i++) p[i] = (unsigned char)c;
  return d;
}
void* memcpy(void* d, const void* s, size_t n) {
  volatile unsigned char* dd = (volatile unsigned char*)d;
  const volatile unsigned char* ss = (const volatile unsigned char*)s;
  for (size_t i = 0; i < n; i++) dd[i] = ss[i];
  return d;
}

// Padding so the binary itself is larger than two pages (used by the mmap2 offset test).
__attribute__((used, aligned(4096))) static const unsigned char FilePad[8192] = { 0x12, 0x34, 0x56, 0x78 };
static uint32_t tls_area[16];
static unsigned char filebuf[8192];

__attribute__((noreturn, used)) static void start_c(void) {
  puts_("w53_sys32: stage 1a memory and TLS through int $0x80\n");

  // ---- brk ----
  uint32_t brk0 = (uint32_t)sys1(SYS_brk, 0);
  check("brk(0) returns a heap break below 4 GiB", brk0 >= 0x10000u && (uint32_t)sys1(SYS_brk, 0) == brk0);
  uint32_t brk1 = brk0 + 0x10000;
  uint32_t r = (uint32_t)sys1(SYS_brk, brk1);
  check("brk grow returns the new break below 4 GiB", r == brk1 && (uint64_t)r < (1ULL << 32));
  volatile uint32_t* heap = (volatile uint32_t*)(uintptr_t)(brk0 + 0x8000);
  *heap = 0x5a5a1234u;
  check("memory below the grown brk is writable", *heap == 0x5a5a1234u);
  r = (uint32_t)sys1(SYS_brk, brk0);
  check("brk shrink returns the old break", r == brk0);
  r = (uint32_t)sys1(SYS_brk, 0x1000);
  check("brk below start_brk keeps the current break", r == brk0);
  r = (uint32_t)sys1(SYS_brk, 0xffffffffu);
  check("brk over the top of the address space is refused", r == brk0);

  // ---- old mmap(2) syscall 90: arguments in a structure ----
  struct ia32_mmap_arg arg;
  memset(&arg, 0, sizeof arg);
  arg.len = 4 * 4096;
  arg.prot = PROT_READ | PROT_WRITE;
  arg.flags = MAP_PRIVATE | MAP_ANONYMOUS;
  arg.fd = 0xffffffffu;
  r = (uint32_t)sys1(SYS_mmap, (uint32_t)(uintptr_t)&arg);
  uint32_t m90 = r;
  check("old mmap (90, struct arguments) returns an address below 4 GiB", is_ok(m90));
  if (is_ok(m90)) {
    volatile uint32_t* p = (volatile uint32_t*)(uintptr_t)m90;
    p[0] = 0xa1b2c3d4u;
    p[1023] = 0x11223344u;
    check("old mmap memory is readable and writable", p[0] == 0xa1b2c3d4u && p[1023] == 0x11223344u);

    check_eq("mprotect to PROT_READ succeeds", sys3(SYS_mprotect, m90, 4096, PROT_READ), 0);
    check_eq("mprotect back to PROT_READ|PROT_WRITE succeeds", sys3(SYS_mprotect, m90, 4096, PROT_READ | PROT_WRITE), 0);

  }
  // unmap the old mapping and the moved one is tested separately below
  check_eq("munmap of the old mmap succeeds", sys2(SYS_munmap, m90, 4 * 4096), 0);

  // ---- old mmap errors and overflow ----
  check_eq("old mmap with an invalid argument pointer returns EFAULT",
           sys1(SYS_mmap, 0x10), -LX_EFAULT);
  arg.len = 0;
  check_eq("old mmap with len 0 returns EINVAL", sys1(SYS_mmap, (uint32_t)(uintptr_t)&arg), -LX_EINVAL);
  arg.len = 0x2000;
  arg.addr = 0xfffff000u;
  arg.flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
  check_eq("old mmap MAP_FIXED with addr + len over 4 GiB returns ENOMEM",
           sys1(SYS_mmap, (uint32_t)(uintptr_t)&arg), -LX_ENOMEM);

  // ---- mmap2 (syscall 192, offset in 4096-byte units) ----
  int32_t fd = sys3(SYS_open, (uint32_t)(uintptr_t)"/bin/w53_sys32", 0 /*O_RDONLY*/, 0);
  check("open /bin/w53_sys32 for the mmap2 offset test", fd >= 0);
  int32_t got = sys3(SYS_read, (uint32_t)fd, (uint32_t)(uintptr_t)filebuf, sizeof filebuf);
  check("the witness file is at least two pages", got >= 8192);
  if (fd >= 0 && got >= 8192) {
    int32_t a2 = sys6(SYS_mmap2, 0, 4096, PROT_READ, MAP_PRIVATE, (uint32_t)fd, 1 /*4096 bytes */);
    uint32_t page = (uint32_t)a2;
    check("mmap2 with offset 1 page returns an address below 4 GiB", is_ok(page));
    if (is_ok(page)) {
      const volatile unsigned char* mp = (const volatile unsigned char*)(uintptr_t)page;
      int same = 1;
      for (int i = 0; i < 64; i++)
        if (mp[i] != filebuf[4096 + i]) same = 0;
      check("mmap2 offset in 4096-byte units maps file page 1", same);
      check_eq("munmap of the mmap2 page succeeds", sys2(SYS_munmap, page, 4096), 0);
    }
    int32_t bad = sys6(SYS_mmap2, 0, 4096, PROT_READ, MAP_PRIVATE, 0xfffffffeu /* -2 */, 0);
    check_eq("mmap2 with a bad fd (sign-extended) returns EBADF", bad, -LX_EBADF);
    int32_t anon = sys6(SYS_mmap2, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, 0xffffffffu, 0);
    check("mmap2 anonymous with fd -1 succeeds below 4 GiB", is_ok((uint32_t)anon));
    if (is_ok((uint32_t)anon)) sys2(SYS_munmap, (uint32_t)anon, 4096);
    check_eq("mmap2 with len 0 returns EINVAL",
             sys6(SYS_mmap2, 0, 0, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, 0xffffffffu, 0), -LX_EINVAL);
    check_eq("mmap2 MAP_FIXED overflow returns ENOMEM",
             sys6(SYS_mmap2, 0xfffff000u, 0x2000, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, 0xffffffffu, 0),
             -LX_ENOMEM);
    sys1(SYS_close, (uint32_t)fd);
  }

  // ---- munmap / mprotect errors and overflow ----
  check_eq("munmap with an unaligned address returns EINVAL", sys2(SYS_munmap, 0x1001, 4096), -LX_EINVAL);
  check_eq("munmap with len 0 returns EINVAL", sys2(SYS_munmap, 0x100000, 0), -LX_EINVAL);
  check_eq("munmap with addr + len over 4 GiB returns EINVAL", sys2(SYS_munmap, 0xfffff000u, 0x2000), -LX_EINVAL);
  check_eq("mprotect with an unaligned address returns EINVAL", sys3(SYS_mprotect, 0x1001, 4096, PROT_READ), -LX_EINVAL);
  check_eq("mprotect with invalid protection bits returns EINVAL", sys3(SYS_mprotect, 0x100000, 4096, 0x100), -LX_EINVAL);
  check_eq("mprotect of unmapped memory returns ENOMEM", sys3(SYS_mprotect, 0x100000, 4096, PROT_READ), -LX_ENOMEM);
  check_eq("mprotect with addr + len over 4 GiB returns ENOMEM", sys3(SYS_mprotect, 0xfffff000u, 0x2000, PROT_READ), -LX_ENOMEM);

  // ---- mremap success, shrink, errors ----
  int32_t mm = sys6(SYS_mmap2, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, 0xffffffffu, 0);
  uint32_t mr0 = (uint32_t)mm;
  check("mmap2 for mremap returns an address below 4 GiB", is_ok(mr0));
  if (is_ok(mr0)) {
    *(volatile uint32_t*)(uintptr_t)mr0 = 0xdeadbeefu;
    int32_t mr = sys5(SYS_mremap, mr0, 4096, 8192, MREMAP_MAYMOVE, 0);
    uint32_t mr1 = (uint32_t)mr;
    check("mremap grow with MAYMOVE returns an address below 4 GiB", is_ok(mr1));
    if (is_ok(mr1)) {
      check("mremap preserves the data", *(volatile uint32_t*)(uintptr_t)mr1 == 0xdeadbeefu);
      *(volatile uint32_t*)(uintptr_t)(mr1 + 4096) = 0x01020304u;
      int32_t sh = sys5(SYS_mremap, mr1, 8192, 4096, MREMAP_MAYMOVE, 0);
      check("mremap shrink succeeds", is_ok((uint32_t)sh));
      if (is_ok((uint32_t)sh)) sys2(SYS_munmap, (uint32_t)sh, 4096);
    }
  }
  check_eq("mremap with an unaligned old address returns EINVAL", sys5(SYS_mremap, 0x1001, 4096, 4096, MREMAP_MAYMOVE, 0), -LX_EINVAL);
  int32_t z = sys6(SYS_mmap2, 0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, 0xffffffffu, 0);
  check_eq("mremap with old_len 0 returns EINVAL", sys5(SYS_mremap, (uint32_t)z, 0, 4096, MREMAP_MAYMOVE, 0), -LX_EINVAL);
  if (z >= 0) sys2(SYS_munmap, (uint32_t)z, 4096);
  check_eq("mremap of unmapped memory returns EFAULT", sys5(SYS_mremap, 0x100000, 4096, 8192, MREMAP_MAYMOVE, 0), -LX_EFAULT);
  check_eq("mremap with old range over 4 GiB returns EINVAL", sys5(SYS_mremap, 0xfffff000u, 0x2000, 4096, MREMAP_MAYMOVE, 0), -LX_EINVAL);
  check_eq("mremap MREMAP_FIXED with new_addr + new_len over 4 GiB returns EINVAL",
           sys5(SYS_mremap, 0x100000, 4096, 0x2000, MREMAP_MAYMOVE | MREMAP_FIXED, 0xfffff000u), -LX_EINVAL);

  // ---- set_thread_area / get_thread_area and %gs ----
  struct user_desc d;
  memset(&d, 0, sizeof d);
  d.entry_number = 0xffffffffu;
  uint32_t base = (uint32_t)(uintptr_t)&tls_area[0];
  d.base_addr = base;
  d.limit = 0xfffu;
  d.flags = 0x41u; // SEG_32BIT | USEABLE, contents data, present, byte granularity
  check_eq("set_thread_area allocates an entry", sys1(SYS_set_thread_area, (uint32_t)(uintptr_t)&d), 0);
  check("set_thread_area wrote back an entry number in the TLS range",
        d.entry_number >= 12 && d.entry_number <= 14);
  uint16_t gs_sel = (uint16_t)((d.entry_number << 3) | 3);
  __asm__ volatile("movw %0, %%gs" : : "r"(gs_sel) : "memory");
  uint32_t v = 0x1234abcd;
  __asm__ volatile("movl %0, %%gs:0x10" : : "r"(v) : "memory");
  uint32_t back = 0;
  __asm__ volatile("movl %%gs:0x10, %0" : "=r"(back));
  check("write and read through %gs use the descriptor base", back == v && tls_area[4] == v);
  struct user_desc dg;
  memset(&dg, 0, sizeof dg);
  dg.entry_number = d.entry_number;
  check_eq("get_thread_area of the allocated entry succeeds", sys1(SYS_get_thread_area, (uint32_t)(uintptr_t)&dg), 0);
  check("get_thread_area returns the base and limit set before",
        dg.base_addr == base && dg.limit == 0xfffu && (dg.flags & 0x41u) == 0x41u);
  struct user_desc bad;
  memset(&bad, 0, sizeof bad);
  bad.entry_number = 7;
  check_eq("get_thread_area with an invalid entry returns EINVAL", sys1(SYS_get_thread_area, (uint32_t)(uintptr_t)&bad), -LX_EINVAL);
  memset(&bad, 0, sizeof bad);
  bad.entry_number = 0xffffffffu;
  bad.base_addr = 0x1000;
  bad.limit = 0xfff;
  bad.flags = 0x40u; // no SEG_32BIT bit
  check_eq("set_thread_area with an invalid descriptor returns EINVAL", sys1(SYS_set_thread_area, (uint32_t)(uintptr_t)&bad), -LX_EINVAL);
  check_eq("set_thread_area with an invalid pointer returns EFAULT", sys1(SYS_set_thread_area, 0x10), -LX_EFAULT);

  // ---- all allocations stay below 4 GiB ----
  uint32_t maps[16];
  int okaddr = 1;
  int nmaps = 0;
  for (int i = 0; i < 16; i++) {
    int32_t a = sys6(SYS_mmap2, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, 0xffffffffu, 0);
    if (!is_ok((uint32_t)a)) { okaddr = 0; break; }
    if ((uint64_t)(uint32_t)a >= (1ULL << 32)) okaddr = 0;
    maps[nmaps++] = (uint32_t)a;
  }
  check("16 anonymous mmap2 allocations are all below 4 GiB", okaddr && nmaps == 16);
  for (int i = 0; i < nmaps; i++) sys2(SYS_munmap, maps[i], 4096);

  // ---- unknown call ----
  check_eq("unknown syscall 999 returns ENOSYS", sys0(999), -LX_ENOSYS);

  puts_(g_fail ? "w53_sys32: FAILED " : "w53_sys32: PASS ");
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
