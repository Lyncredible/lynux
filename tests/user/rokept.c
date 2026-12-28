// A mapping that may never be written, or executed, stays so however it is made again.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define A 0x200000000ul
#define B 0x300000000ul
typedef unsigned long ul;
static const char *res(long r) { return r == -1 ? strerrorname_np(errno) : "ok"; }
static void flags(ul a) {
    char l[512]; FILE *f = fopen("/proc/self/smaps", "r"); int in = 0;
    while (fgets(l, sizeof l, f)) { ul x, y, off; char p[8]; int n = 0; l[strcspn(l, "\n")] = 0; if (sscanf(l, "%lx-%lx %7s %lx %*s %*s %n", &x, &y, p, &off, &n) == 4) { in = x <= a && a < y; if (in) printf("    %lu pages %s %lx %s:", (y - x) / 4096, p, off, strncmp(l + n, "/SYSV", 5) ? l + n : "/SYSV"); } else if (in && !strncmp(l, "VmFlags:", 8)) puts(l + 8); }
    fclose(f);
}
static void tries(ul a) { flags(a); printf("    write %s", res(mprotect((void *)a, 4096, 3))); printf(", execute %s", res(mprotect((void *)a, 4096, 5))); printf(", read %s\n", res(mprotect((void *)a, 4096, 1))); }
static void again(ul a) {
    puts("   as made"); tries(a);
    printf("   remap_file_pages, page 1: %s\n", res(syscall(SYS_remap_file_pages, a, 4096, 0, 1, 0))); tries(a);
    printf("   again, page 0: %s\n", res(syscall(SYS_remap_file_pages, a, 4096, 0, 0, 0))); tries(a);
    ul r = syscall(SYS_mremap, a, 4096, 4096, 3, B); printf("   mremap: %s\n", res(r)); if (r != -1ul) tries(r);
    r = syscall(SYS_mremap, B, 0, 4096, 3, B + 65536); printf("   mremap of a copy: %s\n", res(r)); if (r != -1ul) tries(r);
    int st, k = fork(); if (!k) { puts("   in a child"); tries(B); fflush(stdout), _exit(0); } waitpid(k, &st, 0);
}
static void map(const char *what, const char *f, int fl, int prot, int ty) {
    printf("  %s\n", what), fflush(stdout); int st, k = fork(); if (k) { waitpid(k, &st, 0); if (st) printf("    status %x\n", st); return; }
    int d = open(f, fl); ul p = (ul)mmap((void *)A, 8192, prot, ty | MAP_FIXED, d, 0); if (p == -1ul) printf("    %s\n", res(p)); else again(p); fflush(stdout), _exit(0);
}
static void at(const char *what, int id, int fl) {
    printf("  %s\n", what), fflush(stdout); int st, k = fork(); if (k) { waitpid(k, &st, 0); if (st) printf("    status %x\n", st); return; }
    ul p = (ul)shmat(id, (void *)A, fl); if (p == -1ul) printf("    %s\n", res(p)); else again(p); fflush(stdout), _exit(0);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); umask(0); mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0); mkdir("/tmp/ne", 0777), mount("n", "/tmp/ne", "tmpfs", MS_NOEXEC, 0);
    static const char *const fs[] = {"/tmp/ro", "/tmp/rw", "/tmp/ne/f"}; for (int i = 0; i < 3; i++) { int f = open(fs[i], O_CREAT | O_RDWR, i ? 0666 : 0644); write(f, "secret", 6), ftruncate(f, 8192), close(f); }
    int id = shmget(IPC_PRIVATE, 8192, 0644 | IPC_CREAT), id2 = shmget(IPC_PRIVATE, 8192, 0666 | IPC_CREAT); char *s = shmat(id, 0, 0); strcpy(s, "secret"), strcpy(s + 4096, "second");
    int st, k = fork(); if (!k) {
        setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000);
        puts("case: files"); map("shared, one it may only read", "/tmp/ro", O_RDONLY, 1, MAP_SHARED); map("shared, opened to read", "/tmp/rw", O_RDONLY, 1, MAP_SHARED); map("shared, opened to write", "/tmp/rw", O_RDWR, 1, MAP_SHARED); map("private, one it may only read", "/tmp/ro", O_RDONLY, 1, MAP_PRIVATE); map("shared, of a noexec mount", "/tmp/ne/f", O_RDWR, 1, MAP_SHARED);
        puts("case: segments"); at("read-only, of another", id, SHM_RDONLY); at("to write, of another", id, 0); at("read-only, may be written", id2, SHM_RDONLY); at("to write", id2, 0); at("read-only, to execute", id2, SHM_RDONLY | SHM_EXEC);
        fflush(stdout), _exit(0);
    }
    waitpid(k, &st, 0); puts("case: sealed");
    for (int i = 0; i < 2; i++) { printf("  %s\n", i ? "against future writes" : "against writes"), fflush(stdout); k = fork(); if (!k) { int m = memfd_create("m", MFD_ALLOW_SEALING); ftruncate(m, 8192); fcntl(m, F_ADD_SEALS, i ? F_SEAL_FUTURE_WRITE : F_SEAL_WRITE); ul p = (ul)mmap((void *)A, 8192, 1, MAP_SHARED | MAP_FIXED, m, 0); if (p == -1ul) puts(res(p)); else again(p); fflush(stdout), _exit(0); } waitpid(k, &st, 0); }
    char b[8] = ""; int f = open("/tmp/ro", 0); read(f, b, 6); printf("case: afterwards\n  the file %s, the segment %s %s\n", b, s, s + 4096); puts("TEST PASS rokept"); return 0;
}
