/* test_task_exec_loader.c: negative ELF loader checks for ELF32 and ELF64 through execve,
 * before the point of no return: bad e_phentsize, e_phnum == 0, program header table larger
 * than 64 KiB, a truncated program header table, and PT_INTERP naming a missing file.
 * Every failed execve must return the Linux errno and leave the process and its fd table unchanged.
 * A separate loop repeats failed execve 1000 times and checks the host and guest fd counts. */
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ltest.h"
#include "fake_engine.h"
#include "task.h"
#include "vfs.h"

static lkd_task *E;
static char D[512];
static int have_vfs;

static int allow_all(uint64_t gva, size_t len, int w) { (void)gva; (void)len; (void)w; return 0; }
static int64_t sct(lkd_task *t, unsigned nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    lkd_sysreq rq = { nr, { a0, a1, a2, a3, a4, 0 } };
    return lkd_dispatch(t, &rq);
}
#define P(x) ((uint64_t)(uintptr_t)(x))

static void put16(unsigned char *p, uint16_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void put32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}
static void put64(unsigned char *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

static void elf_hdr(unsigned char *b, int is64, uint16_t phentsize, uint16_t phnum, uint32_t phoff)
{
    memset(b, 0, 512);
    b[0] = 0x7f; b[1] = 'E'; b[2] = 'L'; b[3] = 'F';
    b[4] = is64 ? 2 : 1; b[5] = 1; b[6] = 1;
    put16(b + 16, 2);                         /* ET_EXEC */
    put16(b + 18, is64 ? 62 : 3);             /* EM_X86_64 or EM_386 */
    put32(b + 20, 1);
    if (is64) {
        put64(b + 32, phoff);                 /* e_phoff */
        put16(b + 52, 64);                    /* e_ehsize */
        put16(b + 54, phentsize);             /* e_phentsize */
        put16(b + 56, phnum);                 /* e_phnum */
    } else {
        put32(b + 28, phoff);
        put16(b + 40, 52);
        put16(b + 42, phentsize);
        put16(b + 44, phnum);
    }
}

static void elf_phdr(unsigned char *b, int is64, uint16_t phentsize, int idx, uint32_t type, uint32_t off, uint32_t filesz)
{
    unsigned char *p = b + 64 + (size_t)idx * phentsize;
    if (is64) {
        put32(p + 0, type);
        put32(p + 4, 5);
        put64(p + 8, off);
        put64(p + 16, 0x400000);
        put64(p + 32, filesz);
        put64(p + 40, filesz);
        put64(p + 48, 4096);
    } else {
        put32(p + 0, type);
        put32(p + 4, off);
        put32(p + 8, 0x400000);
        put32(p + 16, filesz);
        put32(p + 20, filesz);
        put32(p + 24, 5);
        put32(p + 28, 4096);
    }
}

static void write_file(const char *name, const void *data, size_t n)
{
    char p[1024];
    snprintf(p, sizeof p, "%s/%s", D, name);
    int fd = open(p, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    if (fd >= 0) { (void)!write(fd, data, n); close(fd); }
    chmod(p, 0755);
}

static char *path(const char *name)
{
    static char buf[8][1024];
    static int i;
    char *b = buf[i++ & 7];
    snprintf(b, 1024, "%s/%s", D, name);
    return b;
}

static int count_host_fds(void)
{
    int n = 0;
    for (int fd = 0; fd < 1024; fd++)
        if (fcntl(fd, F_GETFD) >= 0) n++;
    return n;
}

static int64_t run_exec(const char *name)
{
    char *argv[] = { "x", NULL };
    char *envp[] = { NULL };
    return sct(E, LKD_NR_execve, P(path(name)), P(argv), P(envp), 0, 0);
}

LT_TEST(elf32_and_elf64_negative_cases)
{
    if (!have_vfs) { LT_CHECK(1); printf("SKIP elf32_and_elf64_negative_cases: no vfs\n"); return; }
    int before = fake_exec_count;
    /* an existing file that is not an ELF interpreter: Linux gives -ELIBBAD */
    unsigned char garbage[160];
    memset(garbage, 'X', sizeof garbage);
    memcpy(garbage, "not an ELF interpreter\n", 23);
    write_file("bad_interp", garbage, sizeof garbage);
    for (int is64 = 0; is64 <= 1; is64++) {
        uint16_t ps = is64 ? 56 : 32;
        const char *tag = is64 ? "ELF64" : "ELF32";
        unsigned char b[512];
        char nm[64];

        /* bad e_phentsize */
        elf_hdr(b, is64, (uint16_t)(ps - 1), 1, 64);
        snprintf(nm, sizeof nm, "%s_phentsize", is64 ? "e64" : "e32");
        write_file(nm, b, 128);
        int64_t r = run_exec(nm);
        printf("%s bad e_phentsize: execve -> %lld\n", tag, (long long)r);
        LT_EQ(r, -LX_ENOEXEC);

        /* e_phnum == 0 */
        elf_hdr(b, is64, ps, 0, 64);
        snprintf(nm, sizeof nm, "%s_phnum0", is64 ? "e64" : "e32");
        write_file(nm, b, 128);
        r = run_exec(nm);
        printf("%s phnum=0: execve -> %lld\n", tag, (long long)r);
        LT_EQ(r, -LX_ENOEXEC);

        /* phnum * phentsize > 65536 */
        uint16_t many = is64 ? 1171 : 2049;
        elf_hdr(b, is64, ps, many, 64);
        snprintf(nm, sizeof nm, "%s_toomany", is64 ? "e64" : "e32");
        write_file(nm, b, 128);
        r = run_exec(nm);
        printf("%s phnum*phentsize > 65536: execve -> %lld\n", tag, (long long)r);
        LT_EQ(r, -LX_ENOEXEC);

        /* truncated program header table: 2 entries declared, only 16 bytes present */
        elf_hdr(b, is64, ps, 2, 64);
        snprintf(nm, sizeof nm, "%s_trunc", is64 ? "e64" : "e32");
        write_file(nm, b, 80);
        r = run_exec(nm);
        printf("%s truncated phdr table: execve -> %lld\n", tag, (long long)r);
        LT_EQ(r, -LX_ENOEXEC);

        /* PT_INTERP points to a file that does not exist */
        elf_hdr(b, is64, ps, 1, 64);
        static const char interp[] = "/no-such-interpreter";
        elf_phdr(b, is64, ps, 0, 3 /* PT_INTERP */, 128, sizeof interp);
        memcpy(b + 128, interp, sizeof interp);
        snprintf(nm, sizeof nm, "%s_interp", is64 ? "e64" : "e32");
        write_file(nm, b, 256);
        r = run_exec(nm);
        printf("%s PT_INTERP missing file: execve -> %lld\n", tag, (long long)r);
        LT_EQ(r, -LX_ENOENT);

        /* PT_INTERP points to an existing file that is not a valid ELF interpreter */
        elf_hdr(b, is64, ps, 1, 64);
        char badpath[1024];
        snprintf(badpath, sizeof badpath, "%s/bad_interp", D);
        elf_phdr(b, is64, ps, 0, 3 /* PT_INTERP */, 128, (uint32_t)(strlen(badpath) + 1));
        memcpy(b + 128, badpath, strlen(badpath) + 1);
        snprintf(nm, sizeof nm, "%s_interp_bad", is64 ? "e64" : "e32");
        write_file(nm, b, 256);
        r = run_exec(nm);
        printf("%s PT_INTERP existing non-ELF file: execve -> %lld\n", tag, (long long)r);
        LT_EQ(r, -LX_ELIBBAD);
    }
    /* valid interpreter and executable with PT_INTERP for the 100-success loop */
    unsigned char ib[512];
    elf_hdr(ib, 1, 56, 1, 64);
    elf_phdr(ib, 1, 56, 0, 1 /* PT_LOAD */, 0, 256);
    write_file("e64_okinterp", ib, 256);
    char okpath[1024];
    snprintf(okpath, sizeof okpath, "%s/e64_okinterp", D);
    elf_hdr(ib, 1, 56, 2, 64);
    elf_phdr(ib, 1, 56, 0, 1 /* PT_LOAD */, 0, 512);
    elf_phdr(ib, 1, 56, 1, 3 /* PT_INTERP */, 256, (uint32_t)(strlen(okpath) + 1));
    memcpy(ib + 256, okpath, strlen(okpath) + 1);
    write_file("e64_dyn_ok", ib, 512);
    LT_EQ(fake_exec_count, before);
}

LT_TEST(failed_execve_does_not_leak_fds_1000_times)
{
    if (!have_vfs) { LT_CHECK(1); printf("SKIP failed_execve_does_not_leak_fds_1000_times: no vfs\n"); return; }
    int host_before = count_host_fds();
    int guest_before = lkd_fd_count(E);
    int before = fake_exec_count;
    int64_t last = 0;
    for (int i = 0; i < 1000; i++) {
        last = run_exec((i & 1) ? "e32_interp" : "e64_trunc");
        if (last >= 0) break;
    }
    int host_after = count_host_fds();
    int guest_after = lkd_fd_count(E);
    printf("1000 failed execve: host fds %d -> %d, guest fds %d -> %d, last result %lld\n",
           host_before, host_after, guest_before, guest_after, (long long)last);
    LT_EQ(last, -LX_ENOENT); /* the last iteration used e32_interp */
    LT_EQ(host_after, host_before);
    LT_EQ(guest_after, guest_before);
    LT_EQ(fake_exec_count, before);
}

LT_TEST(failed_execve_extra_cases_and_successful_pt_interp)
{
    if (!have_vfs) { LT_CHECK(1); printf("SKIP failed_execve_extra_cases_and_successful_pt_interp: no vfs\n"); return; }
    int before = fake_exec_count;

    /* 1000 failures: truncated program header table */
    int host_before = count_host_fds(), guest_before = lkd_fd_count(E);
    int64_t last = 0;
    for (int i = 0; i < 1000; i++) {
        last = run_exec((i & 1) ? "e64_trunc" : "e32_trunc");
        if (last >= 0) break;
    }
    int host_after = count_host_fds(), guest_after = lkd_fd_count(E);
    printf("1000 truncated phdr execve: host fds %d -> %d, guest fds %d -> %d, last result %lld\n",
           host_before, host_after, guest_before, guest_after, (long long)last);
    LT_EQ(last, -LX_ENOEXEC);
    LT_EQ(host_after, host_before);
    LT_EQ(guest_after, guest_before);
    LT_EQ(fake_exec_count, before);

    /* 1000 failures: PT_INTERP names an existing non-ELF file */
    host_before = count_host_fds(); guest_before = lkd_fd_count(E);
    last = 0;
    for (int i = 0; i < 1000; i++) {
        last = run_exec((i & 1) ? "e64_interp_bad" : "e32_interp_bad");
        if (last >= 0) break;
    }
    host_after = count_host_fds(); guest_after = lkd_fd_count(E);
    printf("1000 bad interpreter execve: host fds %d -> %d, guest fds %d -> %d, last result %lld\n",
           host_before, host_after, guest_before, guest_after, (long long)last);
    LT_EQ(last, -LX_ELIBBAD);
    LT_EQ(host_after, host_before);
    LT_EQ(guest_after, guest_before);
    LT_EQ(fake_exec_count, before);

    /* 100 successful execve calls with a valid PT_INTERP */
    host_before = count_host_fds(); guest_before = lkd_fd_count(E);
    int ok = 0;
    for (int i = 0; i < 100; i++) {
        int64_t r = run_exec("e64_dyn_ok");
        if (r == LKD_RET_CONTEXT_REPLACED) ok++;
        else { printf("successful PT_INTERP loop stopped at %d: execve -> %lld\n", i, (long long)r); break; }
    }
    host_after = count_host_fds(); guest_after = lkd_fd_count(E);
    printf("100 successful PT_INTERP execve: ok %d, host fds %d -> %d, guest fds %d -> %d, exec_image calls %d\n",
           ok, host_before, host_after, guest_before, guest_after, fake_exec_count - before);
    LT_EQ(ok, 100);
    LT_EQ(fake_exec_count, before + 100);
    LT_EQ(host_after, host_before);
    LT_EQ(guest_after, guest_before);
}

LT_TEST(mismatched_interpreter_class_is_elibbad)
{
    if (!have_vfs) { LT_CHECK(1); printf("SKIP mismatched_interpreter_class_is_elibbad: no vfs\n"); return; }
    int before = fake_exec_count;
    int host_before = count_host_fds(), guest_before = lkd_fd_count(E);
    /* minimal valid interpreter of each class (header and one PT_LOAD) */
    unsigned char ib[512];
    elf_hdr(ib, 1, 56, 1, 64);
    elf_phdr(ib, 1, 56, 0, 1 /* PT_LOAD */, 0, 256);
    write_file("m64_interp", ib, 256);
    elf_hdr(ib, 0, 32, 1, 64);
    elf_phdr(ib, 0, 32, 0, 1 /* PT_LOAD */, 0, 256);
    write_file("m32_interp", ib, 256);
    const char *p64 = path("m64_interp"), *p32 = path("m32_interp");
    for (int is64 = 0; is64 <= 1; is64++) {
        uint16_t ps = is64 ? 56 : 32;
        /* a 64-bit executable with a 32-bit interpreter, or the other way round */
        const char *ip = is64 ? p32 : p64;
        unsigned char b[512];
        memset(b, 0, sizeof b);
        elf_hdr(b, is64, ps, 1, 64);
        elf_phdr(b, is64, ps, 0, 3 /* PT_INTERP */, 128, (uint32_t)(strlen(ip) + 1));
        memcpy(b + 128, ip, strlen(ip) + 1);
        char nm[64];
        snprintf(nm, sizeof nm, "m%s_interp%s", is64 ? "64" : "32", is64 ? "32" : "64");
        write_file(nm, b, 512);
        int64_t r = run_exec(nm);
        printf("%s ELF with a %s interpreter: execve -> %lld\n", is64 ? "ELF64" : "ELF32",
               is64 ? "ELF32" : "ELF64", (long long)r);
        LT_EQ(r, -LX_ELIBBAD);
    }
    LT_EQ(fake_exec_count, before);
    LT_EQ(count_host_fds(), host_before);
    LT_EQ(lkd_fd_count(E), guest_before);
}

int main(void)
{
    LT_EQ(fake_engine_init(), 0);
    lkd_usermem_set_check_fn(allow_all);
    const char *tmp = getenv("TMPDIR");
    snprintf(D, sizeof D, "%s/lkd-task-exec-loader-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(D)) { perror("mkdtemp"); return 1; }
    /* fixtures are created by the negative-cases test; create them first */
    static const char *argv0[] = { "/bin/test", NULL };
    lkd_main_spec spec = { .size = sizeof spec, .exe_path = "/bin/test", .argv = argv0, .cwd = "/" };
    E = lkd_task_create_main(&spec);
    lkd_set_current(E);
    fake_cpu_of(E);
    struct lx_stat st;
    have_vfs = E && lkd_vfs_stat(E, LX_AT_FDCWD, "/", 0, &st) == 0;
    /* create the fixtures before either test (1000-loop uses files from the first test) */
    LT_RUN(elf32_and_elf64_negative_cases);
    LT_RUN(failed_execve_does_not_leak_fds_1000_times);
    LT_RUN(mismatched_interpreter_class_is_elibbad);
    LT_RUN(failed_execve_extra_cases_and_successful_pt_interp);
    char cmd[1200];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", D);
    (void)!system(cmd);
    return lt_finish();
}
