// Witness: a 64-bit program starts a 32-bit ELF (w50_hello32) through execve.
// 1. fork(): the child calls execve("/bin/w50_hello32"); the parent reaps it with wait4 and expects exit code 7.
// 2. Without fork: the process itself calls execve("/bin/w50_hello32") and exits with the child's code 7.
// Both binaries live in the same test root (bin/).
#include "../elf-x86_64/src/rt.h"

#define SYS_fork_ 57
#define SYS_execve_ 59
#define SYS_wait4_ 61

static const char* const ChildPath = "/bin/w50_hello32";
static char* const ChildArgv[] = { (char*)"/bin/w50_hello32", 0 };
static char* const ChildEnvp[] = { 0 };

static int run(void) {
  puts_("w51_forkexec32: 64-bit fork + execve of w50_hello32\n");

  i64 pid = sys0(SYS_fork_);
  if (pid < 0) {
    puts_("w51_forkexec32: FAIL fork\n");
    return 1;
  }
  if (pid == 0) {
    sys3(SYS_execve_, (i64)ChildPath, (i64)ChildArgv, (i64)ChildEnvp);
    puts_("w51_forkexec32: FAIL child execve\n");
    exit_group(99);
  }

  int st = 0;
  i64 w = sys4(SYS_wait4_, pid, (i64)&st, 0, 0);
  int code = (st & 0x7f) == 0 ? (st >> 8) & 0xff : -1;
  if (w != pid || code != 7) {
    puts_("w51_forkexec32: FAIL wait4 status\n");
    return 1;
  }
  puts_("w51_forkexec32: PASS fork child exited 7; now direct execve\n");

  sys3(SYS_execve_, (i64)ChildPath, (i64)ChildArgv, (i64)ChildEnvp);
  puts_("w51_forkexec32: FAIL direct execve\n");
  return 2;
}
WITNESS_MAIN(run)
