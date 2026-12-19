// Witness: dlopen, dlsym and dlclose in a dynamic 32-bit process.
#include <dlfcn.h>
#include <stdio.h>

int main(void) {
  void* m = dlopen("libm.so.6", RTLD_NOW);
  if (!m) { printf("FAIL dlopen: %s\n", dlerror()); return 1; }
  double (*c)(double) = (double (*)(double))dlsym(m, "cos");
  if (!c || c(0.0) != 1.0) { puts("FAIL dlsym cos"); return 1; }
  if (dlopen("libnothing.so.1", RTLD_NOW) || !dlerror()) { puts("FAIL a missing library"); return 1; }
  if (dlclose(m)) { puts("FAIL dlclose"); return 1; }
  puts("w72_dlopen: PASS");
  return 0;
}
