// A file cut off, punched or grown under mappings that have its pages.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#define P 4096
static sigjmp_buf jb; static volatile int sig, code; static char *sh, *ro, *pr; static int f;
static void h(int s, siginfo_t *i, void *u) { sig = s, code = i->si_code; siglongjmp(jb, 1); }
static const char *at(char *p, int w) { static char r[8][20]; static int n; char *b = r[n++ % 8]; if (sigsetjmp(jb, 1)) { sprintf(b, "signal %d/%d", sig, code); return b; } char c = *(volatile char *)p; if (w) *(volatile char *)p = w; sprintf(b, c > 32 ? "%c" : "%d", c); return b; }
static int disk;
static int in(char *p) { if (disk) return 0; // read ahead or not
    unsigned char v[1] = {9}; mincore(p, P, v); return v[0] & 1; }
static long rss(void) { FILE *q = fopen("/proc/self/statm", "r"); long a, b, c = 0; fscanf(q, "%ld %ld %ld", &a, &b, &c); fclose(q); return c; }
static void show(const char *n) {
    char b[8] = ""; int q[2]; pipe(q); long r = write(q[1], sh + P, 4); const char *e = r < 0 ? strerrorname_np(errno) : "ok"; close(q[0]), close(q[1]); r = rss();
    printf("  %s:", n); for (int i = 0; i < 4; i++) printf(" [%d%d%d", in(sh + i * P), in(ro + i * P), in(pr + i * P)), printf(" %s", at(sh + i * P, 0)), printf(" %s", at(sh + i * P + 3000, 0)), printf(" %s %s]", at(ro + i * P + 100, 0), at(pr + i * P + 100, 0)); printf(" write %s\n", e);
}
static void run(const char *fs, const char *path) {
    printf("case: %s\n", fs); static const char *const op[] = {"cut to 0", "cut to 1 page", "cut within page 1", "cut and grown", "punched", "punched within", "cut by another", "opened with O_TRUNC", "cut, then written", "collapse", "zeroed"};
    for (int i = 0; i < 11; i++) { if (disk && (i == 4 || i == 5 || i > 8)) continue; fflush(stdout); int k = fork(), st; if (!k) {
        f = *path == 'm' ? memfd_create("m", 0) : open(path, O_CREAT | O_RDWR | O_TRUNC, 0600); static char b[4 * P]; for (int j = 0; j < 4; j++) memset(b + j * P, 'a' + j, P); pwrite(f, b, sizeof b, 0);
        sh = mmap(0, 4 * P, 3, MAP_SHARED, f, 0), ro = mmap(0, 4 * P, 1, MAP_SHARED, f, 0), pr = mmap(0, 4 * P, 3, MAP_PRIVATE, f, 0); for (int j = 0; j < 4; j++) (void)*(volatile char *)(sh + j * P), (void)*(volatile char *)(ro + j * P), (void)*(volatile char *)(pr + j * P); pr[P + 100] = 'P', pr[3 * P + 100] = 'P';
        struct sigaction a = {.sa_sigaction = h, .sa_flags = SA_SIGINFO}; sigaction(SIGBUS, &a, 0), sigaction(SIGSEGV, &a, 0); errno = 0; int c;
        switch (i) { case 0: ftruncate(f, 0); break; case 1: ftruncate(f, P); break; case 2: ftruncate(f, P + 1000); break; case 3: ftruncate(f, 0), ftruncate(f, 4 * P); break; case 4: fallocate(f, 3, P, 2 * P); break; case 5: fallocate(f, 3, P + 2000, 2000); break; case 6: if (!(c = fork())) ftruncate(f, 0), _exit(0); waitpid(c, 0, 0); break; case 7: { char q[40]; sprintf(q, "/proc/self/fd/%d", f); close(open(q, O_RDWR | O_TRUNC)); break; } case 8: ftruncate(f, 0), pwrite(f, "new", 3, 0); break; case 9: fallocate(f, 8, P, P); break; case 10: fallocate(f, 16, P, P); break; }
        int e = errno; show(op[i]); if (e) printf("   %s\n", strerrorname_np(e)); const char *w = at(sh + 2 * P, 'W'); pread(f, b, 1, 2 * P); printf("   written there %s, the file has %d\n", w, b[0]); fflush(stdout), _exit(0); }
        waitpid(k, &st, 0); if (st) printf("  %s: status %x\n", op[i], st); }
}
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 0); mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0), mkdir("/t", 0755), mount("t", "/t", "tmpfs", 0, 0);
    // With a disk: the same on ext4.
    mkdir("/dev", 0755), mknod("/dev/vda", S_IFBLK | 0600, 0xfd00), mkdir("/d", 0755);
    FILE *q = fopen("/proc/partitions", "r"); char l[99]; int maj, min; while (fgets(l, 99, q)) if (strstr(l, " vda") && sscanf(l, "%d %d", &maj, &min) == 2) unlink("/dev/vda"), mknod("/dev/vda", S_IFBLK | 0600, maj << 8 | min);
    fclose(q); if (!mount("/dev/vda", "/d", "ext4", 0, 0)) { disk = 1, run("ext4", "/d/f"); umount("/d"); puts("TEST PASS cutmap"); return 0; }
    run("tmpfs", "/t/f"), run("memfd", "m"); puts("TEST PASS cutmap"); return 0;
}
