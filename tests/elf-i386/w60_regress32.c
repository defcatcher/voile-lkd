// Witness: corrections found in review of stages 1a and 1b, checked against Linux v6.12.
#include "rt32.h"

struct stat64_32 {
  uint8_t head[44];
  int64_t st_size;
  uint32_t st_blksize;
  uint64_t st_blocks;
  uint32_t atime_sec, atime_nsec, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
  uint64_t st_ino;
} __attribute__((packed));
_Static_assert(sizeof(struct stat64_32) == 96, "i386 stat64 size");

struct iovec32 { uint32_t base, len; };

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_LARGEFILE 0100000
#define O_PATH 010000000

static void memory(void) {
  // Two 800 MiB mappings without MAP_FIXED: more than the 1 GiB MAP_32BIT window holds.
  const uint32_t len = 800u << 20;
  int32_t a = sys6(192 /* mmap2 */, 0, len, 0, 0x22 /* private anonymous */, (uint32_t)-1, 0);
  int32_t b = sys6(192, 0, len, 0, 0x22, (uint32_t)-1, 0);
  check("first 800 MiB mmap2 succeeds", (uint32_t)a < 0xfffff000u);
  // The first process of the run is 32-bit too: it allocates from the compat mmap area below 0xF7FFE000.
  check("it comes from the top of the 32-bit mmap area", (uint32_t)a >= 0x80000000u && (uint32_t)a < 0xf8000000u);
  check("second 800 MiB mmap2 succeeds", (uint32_t)b < 0xfffff000u);
  check("the two mappings do not overlap",
        (uint32_t)a + len <= (uint32_t)b || (uint32_t)b + len <= (uint32_t)a);
  if ((uint32_t)a < 0xfffff000u) sys2(91, a, len);
  if ((uint32_t)b < 0xfffff000u) sys2(91, b, len);
  // MAP_32BIT (0x40) is ignored for a 32-bit call, so it must not limit the size either.
  int32_t c = sys6(192, 0, 1536u << 20, 0, 0x62, (uint32_t)-1, 0);
  check("MAP_32BIT does not limit a 1.5 GiB mmap2", (uint32_t)c < 0xfffff000u);
  if ((uint32_t)c < 0xfffff000u) sys2(91, c, 1536u << 20);
}

static void files(void) {
  static struct stat64_32 st;
  int32_t r = sys2(195 /* stat64 */, "/bin/old_file", &st);
  check_eq("stat64 of a file dated 1960 succeeds", r, 0);
  check_eq("its mtime is the truncated signed value", (int32_t)st.mtime_sec, -315619200);

  static char data[8] = "abcdefg";
  int32_t fd = sys3(5 /* open */, "/w60_iov", O_RDWR | O_CREAT | O_TRUNC, 0600);
  check("open a scratch file", fd >= 0);
  static struct iovec32 iov[2];
  iov[0].base = (uint32_t)data; iov[0].len = 4;
  iov[1].base = (uint32_t)data; iov[1].len = 0x80000000u;
  check_eq("writev with a negative compat length is EINVAL", sys3(146, fd, iov, 2), -22);
  check_eq("readv with a negative compat length is EINVAL", sys3(145, fd, iov, 2), -22);
  check_eq("nothing was written", sys3(19 /* lseek */, fd, 0, 2), 0);
  sys1(6, fd);
  sys1(10 /* unlink */, "/w60_iov");

  fd = sys3(5, "/w60_big", O_WRONLY | O_CREAT | O_TRUNC | O_LARGEFILE, 0600);
  check("create the large file", fd >= 0);
  check_eq("ftruncate64 to 3 GiB", sys3(194, fd, 0xC0000000u, 0), 0);
  sys1(6, fd);
  check_eq("open with O_TRUNC without O_LARGEFILE is EOVERFLOW",
           sys3(5, "/w60_big", O_WRONLY | O_TRUNC, 0), -75);
  check_eq("creat-style open is EOVERFLOW too", sys3(5, "/w60_big", O_WRONLY | O_CREAT | O_TRUNC, 0600), -75);
  r = sys2(195, "/w60_big", &st);
  check("the large file was not truncated", r == 0 && st.st_size == 0xC0000000ll);
  fd = sys3(5, "/w60_big", O_PATH, 0);
  check("O_PATH open of a large file succeeds", fd >= 0);
  if (fd >= 0) sys1(6, fd);
  sys1(10, "/w60_big");
}

__attribute__((force_align_arg_pointer, noreturn)) void _start(void) {
  memory();
  files();
  finish("w60_regress32");
}
