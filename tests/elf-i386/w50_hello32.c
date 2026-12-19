// Witness: the simplest 32-bit Linux ELF run by fexdarwin. Writes a line through int $0x80 (write), checks argc,
// argv[0], AT_PAGESZ and that the initial stack address is below 4 GiB, then exits through int $0x80 exit_group with
// code 7. Built with zig cc -target x86-linux-musl, -nostdlib, static, no PIE.
#include <stdint.h>

#define SYS_write 4
#define SYS_exit_group 252
#define AT_NULL 0
#define AT_PAGESZ 6

static inline int32_t sys_write(uint32_t fd, const void* buf, uint32_t len) {
  int32_t ret;
  __asm__ volatile("int $0x80" : "=a"(ret) : "a"(SYS_write), "b"(fd), "c"(buf), "d"(len) : "memory");
  return ret;
}

static inline void sys_exit_group(uint32_t code) {
  __asm__ volatile("int $0x80" : : "a"(SYS_exit_group), "b"(code) : "memory");
  __builtin_unreachable();
}

static void put(const char* s, uint32_t n) {
  sys_write(1, s, n);
}

static uint32_t slen(const char* s) {
  uint32_t n = 0;
  while (s[n]) n++;
  return n;
}

static void say(const char* s) {
  put(s, slen(s));
}

static int contains(const char* hay, const char* needle) {
  for (uint32_t i = 0; hay[i]; i++) {
    uint32_t j = 0;
    while (needle[j] && hay[i + j] == needle[j]) j++;
    if (!needle[j]) return 1;
  }
  return 0;
}

static void fail(const char* what) {
  say("w50_hello32: FAIL: ");
  say(what);
  say("\n");
  sys_exit_group(1);
}

__attribute__((noreturn, used)) static void start_c(uint32_t* sp) {
  say("w50_hello32: hello from a 32-bit x86 ELF through int $0x80\n");

  // The stack pointer itself must be below 4 GiB (the 32-bit address space) and 16-byte aligned at entry.
  if ((uint64_t)(uintptr_t)sp >= 0x100000000ULL || sp == 0) fail("stack address is not below 4 GiB");
  if (((uintptr_t)sp & 15) != 0) fail("entry esp is not 16-byte aligned");

  uint32_t argc = sp[0];
  if (argc != 1) fail("argc is not 1");
  const char* argv0 = (const char*)sp[1];
  if (argv0 == 0 || argv0[0] == 0) fail("argv[0] is empty");
  if (!contains(argv0, "w50_hello32")) fail("argv[0] is not w50_hello32");

  // Skip argv and envp to the auxv: pairs of 32-bit words until AT_NULL.
  uint32_t* p = sp + 1;
  while (*p) p++;
  p++;
  while (*p) p++;
  p++;
  uint32_t pagesz = 0;
  for (;;) {
    uint32_t type = p[0];
    uint32_t val = p[1];
    if (type == AT_NULL) break;
    if (type == AT_PAGESZ) pagesz = val;
    p += 2;
  }
  if (pagesz != 4096) fail("AT_PAGESZ is not 4096");

  say("w50_hello32: PASS (argc=1, argv[0]=w50_hello32, AT_PAGESZ=4096, stack below 4 GiB, esp 16-byte aligned)\n");
  sys_exit_group(7);
}

__attribute__((naked, noreturn)) void _start(void) {
  __asm__ volatile(
    "movl %esp, %eax\n\t"
    "pushl %eax\n\t"
    "call start_c\n\t"
    "hlt\n\t");
}
