/* Witness of the 32-bit program list (stage 4). Every process prints its image name, pointer size and which unix side
 * of Wine it runs on, read from /proc/PID/maps through drive Z:.
 *   chain                 print and exit 7
 *   chain run PROG ARGS   start PROG with the standard handles inherited, exit with its code
 *   chain feed PROG ARGS  as run, over two pipes: send a line, print what comes back
 *   chain echo            read a line from stdin, print it, exit 42 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

/* /proc/self through Z: is the wineserver's: find the processes whose maps hold this program's file instead. */
static const char *unix_side(const char *name)
{
    static char line[1024];
    const char *ret = "unknown";
    char want[280], path[64];
    WIN32_FIND_DATAA d;
    HANDLE find = FindFirstFileA("Z:\\proc\\*", &d);
    if (find == INVALID_HANDLE_VALUE) return ret;
    snprintf(want, sizeof want, "/%s\n", name);
    do {
        int mine = 0;
        const char *side = NULL;
        if (d.cFileName[0] < '0' || d.cFileName[0] > '9') continue;
        snprintf(path, sizeof path, "Z:\\proc\\%s\\maps", d.cFileName);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        while (fgets(line, sizeof line, f)) {
            size_t len = strlen(line), w = strlen(want);
            if (len >= w && !_stricmp(line + len - w, want)) mine = 1;
            if (strstr(line, "/i386-unix/ntdll.so")) side = "i386-unix";
            if (strstr(line, "/x86_64-unix/ntdll.so")) side = "x86_64-unix";
        }
        fclose(f);
        if (!mine || !side) continue;
        ret = strcmp(ret, "unknown") && strcmp(ret, side) ? "mixed" : side;
    } while (FindNextFileA(find, &d));
    FindClose(find);
    return ret;
}

static int spawn(int argc, char **argv, HANDLE in, HANDLE out, PROCESS_INFORMATION *pi)
{
    char cmd[2048] = "";
    STARTUPINFOA si = {sizeof si};
    for (int i = 0; i < argc; i++) {
        strcat(cmd, "\"");
        strcat(cmd, argv[i]);
        strcat(cmd, "\" ");
    }
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in;
    si.hStdOutput = out;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, pi)) return 1;
    printf("chain: CreateProcess %s failed %lu\n", argv[0], GetLastError());
    return 0;
}

static int finish(PROCESS_INFORMATION *pi)
{
    DWORD code = 99;
    WaitForSingleObject(pi->hProcess, 60000);
    GetExitCodeProcess(pi->hProcess, &code);
    return (int)code;
}

int main(int argc, char **argv)
{
    const char *name = strrchr(argv[0], '\\');
    PROCESS_INFORMATION pi;
    setvbuf(stdout, NULL, _IONBF, 0);
    name = name ? name + 1 : argv[0];
    printf("chain: %s %d-bit %s\n", name, (int)sizeof(void *) * 8, unix_side(name));
    if (argc < 2) return 7;
    if (!strcmp(argv[1], "echo")) {
        char line[64] = "";
        if (!fgets(line, sizeof line, stdin)) return 1;
        printf("chain: got %s", line);
        return 42;
    }
    if (!strcmp(argv[1], "run") && argc > 2) {
        if (!spawn(argc - 2, argv + 2, GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE), &pi)) return 2;
        return finish(&pi);
    }
    if (!strcmp(argv[1], "feed") && argc > 2) {
        SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
        HANDLE in_r, in_w, out_r, out_w;
        DWORD n;
        char buf[512];
        if (!CreatePipe(&in_r, &in_w, &sa, 0) || !CreatePipe(&out_r, &out_w, &sa, 0)) return 3;
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
        if (!spawn(argc - 2, argv + 2, in_r, out_w, &pi)) return 2;
        CloseHandle(in_r);
        CloseHandle(out_w);
        WriteFile(in_w, "ping\n", 5, &n, NULL);
        CloseHandle(in_w);
        while (ReadFile(out_r, buf, sizeof buf, &n, NULL) && n) fwrite(buf, 1, n, stdout);
        int code = finish(&pi);
        printf("chain: child exit %d\n", code);
        return code;
    }
    return 5;
}
