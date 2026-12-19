// Guest half of hostfd.sh: 1000 open/close cycles and 1000 failed opens between two pauses, during which the
// script counts the descriptors of the host process.
#include "rt32.h"

static void pause_for(int seconds) {
  int32_t ts[2] = {seconds, 0};
  sys2(162 /* nanosleep */, ts, 0);
}

__attribute__((force_align_arg_pointer, noreturn)) void _start(void) {
  // One cycle first, so that whatever the engine opens lazily is open before the first count.
  sys1(6, sys3(5, "/bin/w61_hostfd", 0, 0));
  put("READY\n");
  pause_for(4);
  int bad = 0;
  for (int i = 0; i < 1000; i++) {
    int32_t fd = sys3(5, "/bin/w61_hostfd", 0, 0);
    if (fd < 0 || sys1(6, fd) != 0) bad++;
    if (sys3(5, "/no/such/file", 0, 0) != -2) bad++;
  }
  check_eq("1000 open/close cycles and 1000 failed opens", bad, 0);
  put("DONE\n");
  pause_for(4);
  finish("w61_hostfd");
}
