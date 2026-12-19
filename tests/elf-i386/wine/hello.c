/* Console witness of the Wine stage: prints what it sees, writes and reads a file, exits with 40 + argc.
 * "sleep N" as the arguments keeps the process alive so that its /proc/PID/maps can be read. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    BOOL wow64 = FALSE;
    char path[MAX_PATH], line[64] = "";
    IsWow64Process(GetCurrentProcess(), &wow64);
    printf("hello: pointer %d bytes, wow64 %d, argc %d, arg1 %s\n", (int)sizeof(void *), wow64, argc,
           argc > 1 ? argv[1] : "-");
    GetTempPathA(sizeof path, path);
    strcat(path, "w80.txt");
    FILE *f = fopen(path, "w");
    if (!f) return 1;
    fprintf(f, "%d\n", 12345);
    fclose(f);
    f = fopen(path, "r");
    if (!f || !fgets(line, sizeof line, f)) return 2;
    fclose(f);
    DeleteFileA(path);
    if (strcmp(line, "12345\n")) return 3;
    printf("hello: file ok\n");
    fflush(stdout);
    if (argc > 2 && !strcmp(argv[1], "sleep")) Sleep(atoi(argv[2]) * 1000);
    return 40 + argc;
}
