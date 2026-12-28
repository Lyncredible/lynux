// fallocate on tmpfs and memfds.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>
static const char *res(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
int main(void) { setvbuf(stdout, 0, _IOLBF, 0); mkdir("/t", 0755), mount("t", "/t", "tmpfs", 0, 0), chmod("/t", 0777); puts("case: tmpfs"); if (!fork()) {
 static const struct { const char *n; int mode; long off, len; } T[] = {{"allocate", 0, 0, 8}, {"keep", 1, 0, 8}, {"nothing new", 0, 0, 1}, {"punch", 3, 0, 1}, {"punch past the end", 3, 9, 1}, {"zero", 16, 0, 1}};
 for (int i = 0; i < 12; i++) { int k = i % 6; unlink("/t/f"); int f = open("/t/f", O_CREAT | O_RDWR, 0600); static char b[12288]; memset(b, 'a', sizeof b), pwrite(f, b, sizeof b, 0); struct timespec old[2] = {{1000, 0}, {1000, 0}}; fchmod(f, 06777), futimens(f, old); struct stat x, y; fstat(f, &x); usleep(20000); fflush(stdout); if (!fork()) { if (i > 5) setgid(1000), setuid(1000); int g = open("/t/f", O_RDWR), r = fallocate(g, T[k].mode, T[k].off * 4096, T[k].len * 4096); fstat(f, &y); printf("  %s%s: %s%s%s, mode %o, size %ld, blocks %ld\n", T[k].n, i > 5 ? " by another" : "", res(r), y.st_mtime != 1000 ? ", mtime" : "", y.st_ctim.tv_sec != x.st_ctim.tv_sec || y.st_ctim.tv_nsec != x.st_ctim.tv_nsec ? ", ctime" : "", y.st_mode & 07777, (long)y.st_size, (long)y.st_blocks); fflush(stdout); _exit(0); } wait(0); close(f); }
 puts("case: a small one"); mkdir("/s", 0755), mount("s", "/s", "tmpfs", 0, "size=1m"); int f = open("/s/f", O_CREAT | O_RDWR, 0600); static char big[1 << 20], q[4096]; struct statfs v;
 #define P 4096l
 #define SHOW(n) do { fstat(f, &st), statfs("/s", &v); printf("  %s: size %ld, blocks %ld, free %ld, data", n, (long)st.st_size, (long)st.st_blocks, (long)v.f_bfree); off_t a = 0, e; for (int i = 0; i < 9; i++) { if ((a = lseek(f, a, SEEK_DATA)) < 0) { printf(" %s", strerrorname_np(errno)); break; } e = lseek(f, a, SEEK_HOLE), printf(" %ld-%ld", a / P, (e + P - 1) / P), a = e; } puts(""); } while (0)
 struct stat st; pwrite(f, "x", 1, 0); printf("  too much: %s\n", res(fallocate(f, 0, 0, 2 << 20))); SHOW("then"); printf("  just too much: %s\n", res(fallocate(f, 0, P, 1 << 20))); SHOW("then"); printf("  half: %s\n", res(fallocate(f, 0, 0, 1 << 19))); SHOW("then"); printf("  the rest: %s\n", res(fallocate(f, 1, 1 << 19, 1 << 19))); SHOW("then");
 printf("  written: %s\n", res(pwrite(f, "y", 1, 5 * P))); SHOW("then"); pread(f, big, 1 << 19, 0); SHOW("read"); char *m = mmap(0, 1 << 19, 3, MAP_SHARED, f, 0); (void)*(volatile char *)(m + 9 * P); SHOW("read through a mapping"); m[12 * P] = 1; SHOW("written through a mapping");
 int g = open("/s/g", O_CREAT | O_RDWR, 0600); printf("  another file: %s\n", res(pwrite(g, q, P, 0))); ftruncate(f, 1 << 19); SHOW("cut to its size"); printf("  another file: %s\n", res(pwrite(g, q, P, 0))); fallocate(f, 3, 8 * P, 8 * P); SHOW("punched"); ftruncate(f, 6 * P + 5); SHOW("cut"); ftruncate(f, 20 * P); SHOW("grown"); fallocate(f, 1, 30 * P, 4 * P); SHOW("past the end, kept"); ftruncate(f, 40 * P); SHOW("grown over it"); printf("  odd ends: %s\n", res(fallocate(f, 0, 41 * P + 7, P))); SHOW("then");
 puts("case: a memfd"); f = memfd_create("m", MFD_ALLOW_SEALING); printf("  %s\n", res(fallocate(f, 0, 0, 8 * P))); SHOW("then"); fcntl(f, F_ADD_SEALS, F_SEAL_GROW); printf("  sealed, within: %s\n", res(fallocate(f, 0, 0, 8 * P))); printf("  past the end: %s\n", res(fallocate(f, 0, 0, 9 * P))); printf("  past, kept: %s\n", res(fallocate(f, 1, 0, 9 * P))); SHOW("then"); fcntl(f, F_ADD_SEALS, F_SEAL_WRITE); printf("  write sealed: %s\n", res(fallocate(f, 0, 0, 8 * P)));
 _exit(0); } wait(0); puts("TEST PASS shfalloc"); return 0; }
