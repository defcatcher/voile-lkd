// Minimal runtime of the i386 witnesses: int $0x80 wrappers, printing and checks. No libc.
#include <stddef.h>
#include <stdint.h>

static inline int32_t sys6(uint32_t nr, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e, uint32_t f) {
  int32_t ret;
  // ebp carries the sixth argument and cannot be named as a constraint: load it around the int.
  uint32_t args[2] = {nr, f};
  __asm__ volatile("pushl %%ebp\n\t"
                   "movl 4(%%eax), %%ebp\n\t"
                   "movl (%%eax), %%eax\n\t"
                   "int $0x80\n\t"
                   "popl %%ebp"
                   : "=a"(ret)
                   : "a"(args), "b"(a), "c"(b), "d"(c), "S"(d), "D"(e)
                   : "memory", "cc");
  return ret;
}
#define sys0(n) sys6(n, 0, 0, 0, 0, 0, 0)
#define sys1(n, a) sys6(n, (uint32_t)(a), 0, 0, 0, 0, 0)
#define sys2(n, a, b) sys6(n, (uint32_t)(a), (uint32_t)(b), 0, 0, 0, 0)
#define sys3(n, a, b, c) sys6(n, (uint32_t)(a), (uint32_t)(b), (uint32_t)(c), 0, 0, 0)
#define sys4(n, a, b, c, d) sys6(n, (uint32_t)(a), (uint32_t)(b), (uint32_t)(c), (uint32_t)(d), 0, 0)
#define sys5(n, a, b, c, d, e) sys6(n, (uint32_t)(a), (uint32_t)(b), (uint32_t)(c), (uint32_t)(d), (uint32_t)(e), 0)

static void put(const char *s) {
  uint32_t n = 0;
  while (s[n]) n++;
  sys3(4 /* write */, 1, s, n);
}

static void put_num(int64_t v) {
  char buf[24];
  int i = sizeof buf - 1;
  int neg = v < 0;
  uint32_t u = neg ? 0u - (uint32_t)v : (uint32_t)v; // the witnesses print 32-bit values
  buf[i] = 0;
  do { buf[--i] = (char)('0' + u % 10); u /= 10; } while (u);
  if (neg) buf[--i] = '-';
  put(buf + i);
}

static int passed, total;
static void check(const char *what, int ok) {
  total++;
  if (ok) passed++;
  put(ok ? "ok   " : "FAIL ");
  put(what);
  put("\n");
}
static void check_eq(const char *what, int32_t got, int32_t want) {
  check(what, got == want);
  if (got != want) { put("     got "); put_num(got); put(", want "); put_num(want); put("\n"); }
}
__attribute__((noreturn)) static void finish(const char *name) {
  put(name);
  put(passed == total ? ": PASS " : ": FAIL ");
  put_num(passed); put("/"); put_num(total); put("\n");
  sys1(252 /* exit_group */, passed == total ? 0 : 1);
  __builtin_unreachable();
}
