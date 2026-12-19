// Witness: execve from a dynamic 32-bit image to a 64-bit one and back. Built twice: w74_exec32 (i386 glibc) and
// w74_exec64 (static x86-64).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char** argv) {
  int hop = argc > 1 ? atoi(argv[1]) : 0;
  const char* e = getenv("W74");
  if (hop && (!e || strcmp(e, "kept") != 0)) return 3;
  if (hop == 4) {
    if (sizeof(void*) != 4) return 4;
    puts("w74_exec: PASS 32 -> 64 -> 32 -> 64 -> 32");
    return 0;
  }
  setenv("W74", "kept", 1);
  char next[4];
  snprintf(next, sizeof next, "%d", hop + 1);
  const char* path = sizeof(void*) == 4 ? "/bin/w74_exec64" : "/bin/w74_exec32";
  char* const av[] = {(char*)path, next, 0};
  // two rounds: 32 -> 64 -> 32, then from a forked child
  if (hop == 2) {
    pid_t c = fork();
    if (c == 0) {
      char* const av64[] = {"/bin/w74_exec64", "99", 0};
      if (argc > 2) _exit(5);
      execv(av64[0], av64);
      _exit(6);
    }
    int st = 0;
    if (waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 9) return 7;
  }
  if (hop == 99) return 9;
  execv(path, av);
  perror("execv");
  return 8;
}
