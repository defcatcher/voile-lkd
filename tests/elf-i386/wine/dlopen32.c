/* Loads every name of the list file with dlopen(RTLD_NOW): ntdll.so first and RTLD_GLOBAL, as the Wine loader does. */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    char name[512];
    int ok = 0, total = 0;
    FILE *f = fopen(argv[1], "r");
    if (!f) return 2;
    while (fgets(name, sizeof name, f)) {
        name[strcspn(name, "\n")] = 0;
        total++;
        if (dlopen(name, RTLD_NOW | RTLD_GLOBAL)) {
            ok++;
            printf("ok   %s\n", name);
        } else {
            printf("FAIL %s: %s\n", name, dlerror());
        }
    }
    printf("dlopen32: %d/%d\n", ok, total);
    return ok == total ? 0 : 1;
}
