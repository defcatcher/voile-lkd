// Witness: negative ELF loader checks for ELF32 and ELF64 through real execve.
// Each malformed file must give the right errno (ENOEXEC, ENOENT for a missing PT_INTERP,
// ELIBBAD for an existing non-ELF interpreter), the process must continue (no crash, no
// hang), and repeated failed execve calls must not grow the guest fd table. 100 successful
// execve calls with a valid PT_INTERP must also leave the fd count unchanged.
#include "../elf-x86_64/src/rt.h"

#define SYS_execve_ 59
#define SYS_fork_ 57
#define SYS_wait4_ 61
#define SYS_fcntl_ 72
#define SYS_setrlimit_ 160
#define F_GETFD_ 1
#define LX_ENOEXEC 8
#define LX_ENOENT 2
#define LX_ELIBBAD 80

static i64 do_exec(const char* path) {
  char* const argv[] = { (char*)path, 0 };
  char* const envp[] = { 0 };
  return sys3(SYS_execve_, (i64)path, (i64)argv, (i64)envp);
}

static int fd_count(void) {
  int n = 0;
  for (int fd = 0; fd < 256; fd++)
    if (sys3(SYS_fcntl_, fd, F_GETFD_, 0) >= 0) n++;
  return n;
}

static void put_i(i64 v) { put_dec(v); }

static int child_exec_status(const char* path) {
  i64 pid = sys0(SYS_fork_);
  if (pid == 0) {
    do_exec(path);
    sys1(SYS_exit_group, 99);
  }
  if (pid < 0) return -1;
  int st = 0;
  i64 r = sys4(SYS_wait4_, pid, (i64)&st, 0, 0);
  if (r != pid || (st & 0x7f)) return -2;
  return (st >> 8) & 0xff;
}

static int child_exec_full_fds(const char* path) {
  i64 pid = sys0(SYS_fork_);
  if (pid == 0) {
    u64 rl[2] = { 64, 64 };
    sys3(SYS_setrlimit_, 7 /*RLIMIT_NOFILE*/, (i64)rl, 0);
    for (int i = 0; i < 4096; i++) {
      if (sys3(SYS_fcntl_, 0, 0 /*F_DUPFD*/, 0) < 0) break;
    }
    do_exec(path);
    sys1(SYS_exit_group, 99);
  }
  if (pid < 0) return -1;
  int st = 0;
  i64 r = sys4(SYS_wait4_, pid, (i64)&st, 0, 0);
  if (r != pid || (st & 0x7f)) return -2;
  return (st >> 8) & 0xff;
}

static int run(void) {
  static const char* const paths[] = {
      "/bin/e32_phentsize", "/bin/e32_phnum0", "/bin/e32_toomany", "/bin/e32_trunc", "/bin/e32_interp",
      "/bin/e32_interp_bad", "/bin/e32_interp64",
      "/bin/e64_phentsize", "/bin/e64_phnum0", "/bin/e64_toomany", "/bin/e64_trunc", "/bin/e64_interp",
      "/bin/e64_interp_bad", "/bin/e64_interp32",
  };
  static const i64 want[] = { -LX_ENOEXEC, -LX_ENOEXEC, -LX_ENOEXEC, -LX_ENOEXEC, -LX_ENOENT, -LX_ELIBBAD,
                              -LX_ELIBBAD,
                              -LX_ENOEXEC, -LX_ENOEXEC, -LX_ENOEXEC, -LX_ENOEXEC, -LX_ENOENT, -LX_ELIBBAD,
                              -LX_ELIBBAD };
  puts_("w52_loader_neg: negative ELF32/ELF64 loader cases through execve\n");
  for (int i = 0; i < 14; i++) {
    i64 r = do_exec(paths[i]);
    puts_(r == want[i] ? "ok   " : "FAIL ");
    puts_(paths[i]);
    puts_(" -> ");
    put_i(r);
    puts_("\n");
    check64(paths[i], (u64)r, (u64)want[i]);
  }

  // 1000 failed execve with a truncated program header table.
  int before = fd_count();
  i64 last = 0;
  for (int i = 0; i < 1000; i++) {
    last = do_exec((i & 1) ? "/bin/e64_trunc" : "/bin/e32_trunc");
    if (last != -LX_ENOEXEC) {
      puts_("FAIL 1000 truncated phdr loop at iteration ");
      put_i(i);
      puts_(" -> ");
      put_i(last);
      puts_("\n");
      g_fail++;
      break;
    }
  }
  int after = fd_count();
  puts_("1000 truncated phdr execve: guest fds ");
  put_i(before);
  puts_(" -> ");
  put_i(after);
  puts_("\n");
  check64("expected errno on last truncated phdr execve", (u64)last, (u64)-(i64)LX_ENOEXEC);
  check64("guest fd count is unchanged after 1000 truncated phdr execve", (u64)after, (u64)before);

  // 1000 failed execve with PT_INTERP naming an existing non-ELF file (Linux ELIBBAD).
  before = fd_count();
  last = 0;
  for (int i = 0; i < 1000; i++) {
    last = do_exec((i & 1) ? "/bin/e64_interp_bad" : "/bin/e32_interp_bad");
    if (last != -LX_ELIBBAD) {
      puts_("FAIL 1000 bad interpreter loop at iteration ");
      put_i(i);
      puts_(" -> ");
      put_i(last);
      puts_("\n");
      g_fail++;
      break;
    }
  }
  after = fd_count();
  puts_("1000 bad interpreter execve: guest fds ");
  put_i(before);
  puts_(" -> ");
  put_i(after);
  puts_("\n");
  check64("expected errno on last bad interpreter execve", (u64)last, (u64)-(i64)LX_ELIBBAD);
  check64("guest fd count is unchanged after 1000 bad interpreter execve", (u64)after, (u64)before);

  // 100 successful execve with a valid PT_INTERP (interpreter exits 0).
  before = fd_count();
  int ok = 0;
  for (int i = 0; i < 100; i++) {
    int st = child_exec_status("/bin/e64_dyn_ok");
    if (st == 0) ok++;
    else {
      puts_("FAIL successful PT_INTERP execve at iteration ");
      put_i(i);
      puts_(" status ");
      put_i(st);
      puts_("\n");
      g_fail++;
      break;
    }
  }
  after = fd_count();
  puts_("100 successful PT_INTERP execve: ok ");
  put_i(ok);
  puts_(", guest fds ");
  put_i(before);
  puts_(" -> ");
  put_i(after);
  puts_("\n");
  check64("100 successful execve with PT_INTERP", (u64)ok, 100);
  check64("guest fd count is unchanged after 100 successful PT_INTERP execve", (u64)after, (u64)before);

  // Successful execve with PT_INTERP while the fd table is full to RLIMIT_NOFILE (Linux allows it).
  int full_st = child_exec_full_fds("/bin/e64_dyn_ok");
  puts_("execve with PT_INTERP and fd table full to RLIMIT_NOFILE: child status ");
  put_i(full_st);
  puts_("\n");
  check64("successful execve with PT_INTERP when the fd table is full", (u64)full_st, 0);
  return finish("w52_loader_neg");
}
WITNESS_MAIN(run)
