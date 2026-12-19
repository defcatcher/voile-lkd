// 32-bit tracee of h63_tracer64: int3 with ebx = a word the tracer reads and writes, then one int $0x80 call.
#include "rt32.h"
static volatile uint32_t word[2] = {0x01020304, 0x05060708};
__attribute__((used)) static void cmain(void) {
  uint32_t edi;
  __asm__ volatile("int3" : "=D"(edi) : "b"(word), "S"(0xcafe0002u), "0"(0) : "memory");
  sys3(4 /* write */, -1, 0x2222, 3);
  sys1(252, word[0] == 0x0a0b0c0d && word[1] == 0x05060708 && edi == 0x1234 ? 7 : 1);
}
__asm__(".text\n.globl _start\n_start:\n  andl $-16, %esp\n  call cmain\n");
