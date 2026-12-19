// 64-bit tracee of w63_ptrace32: int3 with rbx = a word the tracer reads and writes, then one system call.
typedef unsigned long u64;
static volatile unsigned word = 0x01020304;
static long sys1(long n, long a) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a) : "rcx", "r11", "memory");
  return r;
}
__attribute__((used)) static void cmain(void) {
  __asm__ volatile("int3" : : "b"(&word) : "memory");
  sys1(39 /* getpid */, 0);
  sys1(231, word == 0x0a0b0c0d ? 7 : 1);
}
__asm__(".text\n.globl _start\n_start:\n  and $-16, %rsp\n  call cmain\n");
