// PTRACE_EVENT_EXIT and what doesn't wait for it: another tracer's exec, a core
// dump, the OOM killer.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static volatile int *sh;
static int early;
static int put(const char *f, const char *s) { int fd = open(f, O_WRONLY), r = E(write(fd, s, strlen(s))); close(fd); return r; }
static void *body(void *a) {
    sh[0] = syscall(SYS_gettid);
    while (!sh[1]) usleep(1000);
    if (a && !strcmp(a, "end")) syscall(SYS_exit, 0);
    if (a) execl("/proc/thread-self/exe", "x", "image", NULL);
    abort();
}
static int two(void *how) {
    sh[0] = sh[1] = 0;
    int p = fork();
    if (!p) { pthread_t t; struct rlimit r = {RLIM_INFINITY, RLIM_INFINITY}; setrlimit(RLIMIT_CORE, &r), chdir("/tmp"), pthread_create(&t, 0, body, how); if (early) { while (!sh[3]) usleep(1000); syscall(SYS_exit, 0); } pause(); }
    while (!sh[0]) usleep(1000);
    usleep(20000);
    return p;
}
static const char *who(int r, int k) { return r == k ? "pid" : r == sh[0] ? "tid" : r > 0 ? "?" : r ? "none" : "0"; }
static int timed(int p, int *st) { int r = 0; for (int i = 0; i < 300 && !r; i++) if (!(r = waitpid(p, st, __WALL | WNOHANG))) usleep(10000); return r; }
int main(int c, char **v) {
    if (c > 1) { usleep(200000); return 7; }
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    int st, k, r;
    sh = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    mkdir("/tmp", 0755), mount("t", "/tmp", "tmpfs", 0, 0);
    puts("case: another thread than the traced one execs");
    for (int i = 0; i < 2; i++) {
        k = two("exec");
        int tr = fork();
        if (!tr) {
            if (ptrace(PTRACE_SEIZE, k, 0, i ? PTRACE_O_TRACEEXIT : 0)) _exit(1);
            sh[1] = 1;
            if (i) r = timed(k, &st), printf("  %s %x\n", who(r, k), st), ptrace(PTRACE_CONT, k, 0, 0);
            r = timed(k, &st), printf("  a stranger waits: %s %d\n", who(r, k), r < 0 ? errno : 0), _exit(0);
        }
        waitpid(tr, 0, 0), r = waitpid(k, &st, 0), printf("  the parent: %s %x\n", who(r, k), st);
    }
    puts("case: the traced thread ended before");
    for (int i = 0; i < 2; i++) {
        early = 1, k = two(i ? "exec" : "end"), early = 0;
        int tr = fork();
        if (!tr) {
            ptrace(PTRACE_SEIZE, k, 0, 0), sh[3] = 1, usleep(50000), r = waitpid(k, &st, __WALL | WNOHANG), printf("  a stranger waits: %s", who(r, k)), sh[1] = 1;
            r = timed(k, &st), printf(", then %s %d", who(r, k), r < 0 ? errno : st), r = timed(k, &st), printf(", then %s %d\n", who(r, k), r < 0 ? errno : st), _exit(0);
        }
        waitpid(tr, 0, 0), r = waitpid(k, &st, 0), printf("  the parent: %s %x\n", who(r, k), st), sh[3] = 0;
    }
    puts("case: a core dump");
    put("/proc/sys/kernel/core_pattern", "/tmp/core");
    k = two(0), ptrace(PTRACE_SEIZE, k, 0, PTRACE_O_TRACEEXIT), ptrace(PTRACE_SEIZE, sh[0], 0, PTRACE_O_TRACEEXIT), sh[1] = 1;
    r = timed(sh[0], &st), printf("  %s %x\n", who(r, k), st), ptrace(PTRACE_CONT, sh[0], 0, SIGABRT);
    r = timed(sh[0], &st), printf("  %s %x, a core %d\n", who(r, k), st, access("/tmp/core", 0)), ptrace(PTRACE_CONT, sh[0], 0, 0);
    r = timed(k, &st), printf("  %s %x\n", who(r, k), st), ptrace(PTRACE_CONT, k, 0, 0);
    r = timed(sh[0], &st), printf("  %s %x", who(r, k), st), r = timed(k, &st), printf(", %s %x\n", who(r, k), st);
    puts("case: out of memory");
    put("/proc/sys/kernel/printk", "1 4 1 7"); // its reports aren't output
    mkdir("/tmp/cg", 0755), mount("x", "/tmp/cg", "cgroup2", 0, 0), put("/tmp/cg/cgroup.subtree_control", "+memory"), mkdir("/tmp/cg/one", 0755);
    printf("  max %d", put("/tmp/cg/one/memory.max", "33554432")), put("/tmp/cg/one/memory.swap.max", "0"), puts("");
    sh[2] = 0, k = fork();
    if (!k) { put("/tmp/cg/one/cgroup.procs", "0"); while (!sh[2]) usleep(1000); for (;;) memset(malloc(1 << 20), 1, 1 << 20); }
    ptrace(PTRACE_SEIZE, k, 0, PTRACE_O_TRACEEXIT), sh[2] = 1, usleep(500000);
    int q = fork();
    if (!q) { put("/tmp/cg/one/cgroup.procs", "0"), memset(malloc(8 << 20), 1, 8 << 20), _exit(4); }
    r = timed(q, &st), printf("  another goes on: %d %x\n", r == q, st);
    r = timed(k, &st), printf("  the victim: %s %x\n", who(r, k), st), ptrace(PTRACE_CONT, k, 0, 0), r = timed(k, &st), printf("  then %s %x\n", who(r, k), st);
    puts("TEST PASS exitstop");
}
