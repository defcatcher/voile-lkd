// Witness: the ordinary calls of the EasyAntiCheat module's libc imports that int $0x80 did not yet serve (alarm,
// pause, the old fcntl, msync, mlock, mincore, sched_setaffinity, SysV shared memory). Numbers:
// arch/x86/entry/syscalls/syscall_32.tbl of Linux v6.12.
#include "rt32.h"

#define EINTR_ 4
#define EINVAL_ 22
#define ENOSYS_ 38

static volatile int alarms;
static void on_alarm(int sig) { if (sig == 14) alarms++; }
void restorer_old(void);
__asm__(".text\n.globl restorer_old\nrestorer_old:\n  popl %eax\n  movl $119, %eax\n  int $0x80\n");

__attribute__((used)) static void cmain(void) {
  put("w64_eac32: more int $0x80 calls\n");

  uint32_t sa[4] = {(uint32_t)on_alarm, 0x04000000u, (uint32_t)restorer_old, 0};
  check_eq("sigaction SIGALRM", sys3(67, 14, sa, 0), 0);
  check_eq("alarm with none pending", sys1(27, 30), 0);
  check_eq("alarm returns the seconds left", sys1(27, 1), 30);
  check_eq("pause returns EINTR", sys0(29), -EINTR_);
  check_eq("after the handler ran", alarms, 1);

  int32_t fds[2];
  sys1(42 /* pipe */, fds);
  check_eq("fcntl F_SETFD", sys3(55, fds[0], 2, 1), 0);
  check_eq("fcntl F_GETFD", sys3(55, fds[0], 1, 0), 1);
  check_eq("fcntl with the old struct flock is refused", sys3(55, fds[0], 5, 0), -ENOSYS_);

  int32_t page = sys6(192 /* mmap2 */, 0, 16384, 3, 0x22, (uint32_t)-1, 0);
  check("mmap2", page > 0 || (uint32_t)page < 0xfffff000u);
  *(volatile char*)page = 1;
  uint8_t vec[8] = {0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab};
  check_eq("mincore of one page", sys3(218, page, 4096, vec), 0);
  check("one byte written, the page resident", (vec[0] & 1) == 1 && vec[1] == 0xab);
  check_eq("mlock", sys2(150, page, 16384), 0);
  check_eq("munlock", sys2(151, page, 16384), 0);
  check_eq("msync MS_SYNC", sys3(144, page, 16384, 4), 0);
  check_eq("msync with a bad flag is EINVAL", sys3(144, page, 16384, 8), -EINVAL_);

  uint32_t mask[1] = {1};
  check_eq("sched_setaffinity to CPU 0", sys3(241, 0, 4, mask), 0);
  mask[0] = 0;
  check_eq("an empty mask is EINVAL", sys3(241, 0, 4, mask), -EINVAL_);

  int32_t id = sys3(395, 0 /* IPC_PRIVATE */, 16384, 01000 | 0600);
  check("shmget", id >= 0);
  int32_t a = sys3(397, id, 0, 0);
  check("shmat gives an address below 4 GiB", (uint32_t)a < 0xfffff000u && (a & 4095) == 0);
  *(volatile uint32_t*)a = 0x12345678;
  int32_t b = sys3(397, id, 0, 0);
  check("a second attach sees the word", (uint32_t)b < 0xfffff000u && b != a && *(volatile uint32_t*)b == 0x12345678);
  check_eq("shmctl IPC_STAT is not served", sys3(396, id, 2 | 0x100, 0), -ENOSYS_);
  check_eq("shmctl IPC_RMID", sys3(396, id, 0 | 0x100, 0), 0);
  check_eq("shmdt", sys1(398, a), 0);
  check_eq("shmdt", sys1(398, b), 0);
  check_eq("the removed segment is gone", sys3(397, id, 0, 0), -EINVAL_);
  finish("w64_eac32");
}

__asm__(".text\n.globl _start\n_start:\n  andl $-16, %esp\n  call cmain\n");
