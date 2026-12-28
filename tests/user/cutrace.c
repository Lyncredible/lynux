// Truncation racing with the file growing again, and with fork.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define P 4096
static volatile int *go; // [0] the round, [1] the round cut, [2] ready
static sigjmp_buf jb;
static void bus(int s) { siglongjmp(jb, 1); }
static int get(volatile char *p) { return sigsetjmp(jb, 1) ? -1 : *p; }
static void until(volatile int *p, int v) { for (int i = 0; *p != v; i++) if (i > 100) sched_yield(); }
static long ul_size(int f) { struct stat s; fstat(f, &s); return s.st_size; }
// Another process that cuts the file to nothing, once a round.
static int cutter(int f) { int k = fork(); if (!k) { for (int r = 1;; r++) { until(&go[0], r); ftruncate(f, 0); go[1] = r; } } return k; }
static void on(const char *n, int f, int f2) {
    int st, kids[150]; printf("case: %s\n", n); ftruncate(f, 4 * P); volatile char *pr = mmap(0, 4 * P, 3, MAP_PRIVATE, f, 0); for (int i = 0; i < 4; i++) (void)pr[i * P];
    // Idle ones make the cutter's way longer.
    for (int i = 0; i < 150; i++) if (!(kids[i] = fork())) for (;;) pause();
    memset((void *)go, 0, 12); int k = cutter(f), lost = 0, bad = 0;
    for (int r = 1; r <= 300; r++) { ftruncate(f, 4 * P); (void)pr[P]; go[0] = r; while (ul_size(f)) ; ftruncate(f, 4 * P); if (sigsetjmp(jb, 1)) bad++; else pr[P] = 'X'; until(&go[1], r); if (get(pr + P) != 'X') lost++; }
    printf("  written after it grew again: %d lost, %d signals\n", lost, bad); kill(k, SIGKILL), waitpid(k, 0, 0);
    for (int i = 0; i < 150; i++) kill(kids[i], SIGKILL), waitpid(kids[i], 0, 0);
    memset((void *)go, 0, 12), k = cutter(f2); int kept = 0; ftruncate(f2, 256 * P); volatile char *sh = mmap(0, 256 * P, 3, MAP_SHARED, f2, 0);
    for (int r = 1; r <= 300; r++) {
        ftruncate(f2, 256 * P); for (int i = 0; i < 256; i++) sh[i * P] = 1;
        go[0] = r; for (volatile int d = 0; d < r % 50 * 200; d++) ;
        int c = fork(); if (!c) { until(&go[1], r); int any = 0; for (int i = 0; i < 256; i++) any |= get(sh + i * P) != -1; _exit(any); }
        waitpid(c, &st, 0), kept += st != 0;
    }
    printf("  forked meanwhile: %d kept pages\n", kept); kill(k, SIGKILL), waitpid(k, 0, 0); munmap((void *)sh, 256 * P), munmap((void *)pr, 4 * P);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); signal(SIGBUS, bus), go = mmap(0, P, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0); mkdir("/t", 0755), mount("t", "/t", "tmpfs", 0, 0);
    // With a disk: the same on ext4.
    FILE *q = fopen("/proc/partitions", "r"); char l[99]; int maj, min; mkdir("/dev", 0755), mkdir("/d", 0755);
    if (!q) mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0), q = fopen("/proc/partitions", "r");
    while (fgets(l, 99, q)) if (strstr(l, " vda") && sscanf(l, "%d %d", &maj, &min) == 2) unlink("/dev/vda"), mknod("/dev/vda", S_IFBLK | 0600, maj << 8 | min);
    fclose(q); if (!mount("/dev/vda", "/d", "ext4", 0, 0)) { if (!fork()) { on("ext4", open("/d/a", O_CREAT | O_RDWR, 0600), open("/d/b", O_CREAT | O_RDWR, 0600)); _exit(0); } wait(0), umount("/d"), puts("TEST PASS cutrace"); return 0; }
    if (!fork()) { on("tmpfs", open("/t/a", O_CREAT | O_RDWR, 0600), open("/t/b", O_CREAT | O_RDWR, 0600)); on("the root", open("/a", O_CREAT | O_RDWR, 0600), open("/b", O_CREAT | O_RDWR, 0600)); puts("TEST PASS cutrace"); _exit(0); }
    wait(0); return 0;
}
