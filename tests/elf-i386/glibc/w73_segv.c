// Witness: a SIGSEGV handler maps the faulting page and returns; the instruction is restarted.
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <ucontext.h>

static volatile int faults;
static volatile uintptr_t fault_addr, fault_cr2;

static void on_segv(int sig, siginfo_t* si, void* ctx) {
  ucontext_t* uc = ctx;
  faults++;
  fault_addr = (uintptr_t)si->si_addr;
#ifdef __i386__
  fault_cr2 = uc->uc_mcontext.cr2;
#else
  fault_cr2 = uc->uc_mcontext.gregs[REG_CR2];
#endif
  if (mmap((void*)(fault_addr & ~(uintptr_t)0xfff), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0) ==
      MAP_FAILED) {
    signal(sig, SIG_DFL);
  }
}

int main(void) {
  struct sigaction sa = {0};
  sa.sa_sigaction = on_segv;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, 0);
  volatile uint32_t* p = mmap(0, 1 << 16, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return 1;
  p[5] = 0x1234;
  double before = 1.5;
  volatile double x = before * 2;
  p[8192] = 0x5678; // 32 KiB on: another 16 KiB host page (protections of one host page are a union)
  if (faults != 2 || p[5] != 0x1234 || p[8192] != 0x5678 || x != 3.0) { printf("FAIL faults=%d\n", faults); return 1; }
  if (fault_addr != (uintptr_t)&p[8192] || fault_cr2 != fault_addr) { puts("FAIL si_addr/cr2"); return 1; }
  puts("w73_segv: PASS");
  return 0;
}
