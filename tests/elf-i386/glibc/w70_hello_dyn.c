// Witness: a dynamic i386 ELF linked against glibc starts through ld-linux.so.2 and prints with printf.
#include <gnu/libc-version.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/utsname.h>

int main(int argc, char** argv) {
  struct utsname u;
  if (uname(&u) != 0) return 1;
  char* p = malloc(1 << 20); // past the heap threshold: an mmap'd chunk
  if (!p) return 2;
  memset(p, 7, 1 << 20);
  if (p[(1 << 20) - 1] != 7) return 3;
  free(p);
  if (argc != 2 || strcmp(argv[1], "arg") != 0) return 4;
  if (getauxval(AT_BASE) == 0) return 5; // the interpreter was mapped
  printf("w70_hello_dyn: PASS glibc %s, %s %s, pointer %zu bytes, %.3f\n", gnu_get_libc_version(), u.sysname, u.machine,
         sizeof(void*), 3.14159);
  return 0;
}
