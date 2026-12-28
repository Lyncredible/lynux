// MADV_REMOVE: what it punches, and where it is refused.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <unistd.h>
#define A ((char *)0x200000000)
#define PG 4096
static const char *er(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static void fill(void) { for (int i = 0; i < 8; i++) A[i * PG] = i + 1, A[i * PG + 100] = 9; }
static void look(void) { printf("   "); for (int i = 0; i < 8; i++) printf(" %d/%d", A[i * PG], A[i * PG + 100]); puts(""); }
static void rm(const char *w, int at, long len) { printf("  %s: %s\n", w, er(madvise(A + at * PG, len, MADV_REMOVE))); }
static void size(int f) { struct stat s; fstat(f, &s); printf("    size %ld blocks %ld\n", (long)s.st_size, (long)s.st_blocks); }
static void files(int f, const char *w) {
    printf("case: %s\n", w); if (ftruncate(f, 10 * PG)) perror("ftruncate");
    mmap(A, 8 * PG, 3, MAP_SHARED | MAP_FIXED, f, PG); fill(); size(f); rm("two pages", 2, 2 * PG); look(); size(f); rm("one byte", 5, 1); look(); size(f); fflush(stdout); if (!fork()) { rm("in a child", 0, PG); fflush(stdout); _exit(0); } wait(0); look(); rm("all", 0, 8 * PG); look(); size(f);
    fill(); mprotect(A, 8 * PG, 1); rm("read-only now", 1, PG); mprotect(A, 8 * PG, 3); look(); mlock(A + 4 * PG, PG); rm("up to a locked page", 2, 4 * PG); look(); munlock(A + 4 * PG, PG); fill(); munmap(A + 4 * PG, PG); rm("over a hole", 3, 3 * PG); mmap(A + 4 * PG, PG, 3, MAP_SHARED | MAP_FIXED, f, 5 * PG); look();
    fill(); mmap(A, 8 * PG, 3, MAP_PRIVATE | MAP_FIXED, f, PG); rm("private", 0, PG); look(); mmap(A + 4 * PG, 4 * PG, 3, MAP_SHARED | MAP_FIXED, f, 5 * PG); rm("private after shared", 4, 4 * PG); look();
    struct stat a, b; mmap(A, 8 * PG, 3, MAP_SHARED | MAP_FIXED, f, PG); fill(); fstat(f, &a); usleep(20000); rm("times", 1, PG); fstat(f, &b); printf("    mtime %s\n", a.st_mtim.tv_nsec == b.st_mtim.tv_nsec ? "kept" : "new"); ftruncate(f, 4 * PG); rm("past the end", 5, PG); size(f); munmap(A, 8 * PG);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0); mkdir("/r", 0777), mount("r", "/r", "ramfs", 0, 0);
    puts("case: shared anonymous"); mmap(A, 8 * PG, 3, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0); fill(); rm("two pages", 2, 2 * PG); look(); fflush(stdout); if (!fork()) { rm("in a child", 0, PG); fflush(stdout); _exit(0); } wait(0); look(); mprotect(A, 8 * PG, 1); rm("read-only", 5, PG); look(); munmap(A, 8 * PG);
    puts("case: private anonymous"); mmap(A, 8 * PG, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); fill(); rm("private", 0, PG); look(); munmap(A, 8 * PG); rm("nothing", 0, PG);
    files(open("/tmp/f", O_CREAT | O_RDWR, 0600), "tmpfs"); files(memfd_create("m", MFD_ALLOW_SEALING), "memfd"); files(open("/r/f", O_CREAT | O_RDWR, 0600), "ramfs");
    puts("case: others"); { int f = open("/tmp/f", O_RDONLY); ftruncate(open("/tmp/f", O_RDWR), 8 * PG); mmap(A, 8 * PG, 1, MAP_SHARED | MAP_FIXED, f, 0); rm("opened read-only", 0, PG); int m = memfd_create("m", MFD_ALLOW_SEALING); ftruncate(m, 8 * PG); mmap(A, 8 * PG, 3, MAP_SHARED | MAP_FIXED, m, 0); fill(); fcntl(m, F_ADD_SEALS, 0x10); rm("future write sealed", 0, PG); look(); munmap(A, 8 * PG); mmap(A, 8 * PG, 1, MAP_SHARED | MAP_FIXED, m, 0); rm("mapped after the seal", 1, PG); f = open("/tmp/g", O_CREAT | O_RDWR, 0600); ftruncate(f, 8 * PG); mmap(A, 8 * PG, 3, MAP_SHARED | MAP_FIXED, f, 0); mount(0, "/tmp", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0); fill(); rm("mount read-only now", 0, PG); }
    for (int k = 0; k < 2; k++) { mount(0, "/tmp", 0, MS_REMOUNT | MS_BIND, 0); int f = open(k ? "/tmp/h" : "/tmp/i", O_CREAT | O_RDWR, 0600); ftruncate(f, 8 * PG); mmap(A, 8 * PG, 3, MAP_SHARED | MAP_FIXED, f, 0); fill(); int g = k ? FS_APPEND_FL : FS_IMMUTABLE_FL; printf("  flag %s\n", er(ioctl(f, FS_IOC_SETFLAGS, &g))); rm(k ? "append-only" : "immutable", 1, PG); look(); }
    puts("TEST PASS madvrm"); return 0;
}
