// Threads until memory runs out: the process is killed, and all its memory comes back.
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int f(void *x) {
    for (;;) syscall(SYS_pause);
    return 0;
}
static void put(const char *p, const char *v) { FILE *h = fopen(p, "w"); if (h) fputs(v, h), fclose(h); }
static long kills(void) {
    char b[100];
    long n = -1;
    FILE *h = fopen("/proc/vmstat", "r");
    while (h && fgets(b, 100, h)) sscanf(b, "oom_kill %ld", &n);
    if (h) fclose(h);
    return n;
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0), alarm(170);
    put("/proc/sys/kernel/pid_max", "400000"), put("/proc/sys/kernel/threads-max", "300000");
    pid_t other = fork();
    if (!other) for (;;) pause();
    for (int k = 0; k < 2; k++) {
        long was = kills();
        pid_t p = fork();
        if (!p) {
            char *s = mmap(0, 400000L * 512, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            int n = 0;
            while (n < 200000 && clone(f, s + 512L * (n + 1), CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_FILES | CLONE_FS, 0) > 0) n++;
            printf("  threads %d: %s\n", n, strerror(errno)), syscall(SYS_exit_group, 0);
        }
        int w;
        waitpid(p, &w, 0), printf("  ended %x, killed for memory: %ld\n", w, kills() - was);
    }
    int w;
    printf("  the other process: %s\n", waitpid(other, &w, WNOHANG) ? "gone" : "still there"), kill(other, 9), waitpid(other, &w, 0);
    long len = 1200L << 20;
    char *m = mmap(0, len, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (long i = 0; i < len; i += 4096) m[i] = 1;
    puts("  memory is back"), puts("TEST PASS threadsoom");
}
