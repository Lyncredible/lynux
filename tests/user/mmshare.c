// What Linux keeps with the memory and not the process: processes that share
// memory share it, a fork copies it, an exec keeps some of it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#define PR_GET_MDWE 66
#endif
#define E(r) ({ errno = 0; long r_ = (r); errno ? -errno : (int)r_; })
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char sk[65536] __attribute__((aligned(16))); static int what; static volatile int step;
static void until(int n) { for (int i = 0; step < n && i < 20000; i++) usleep(500); }
static const char *get(int pid, const char *f) { static char r[4][100]; static int n; char *b = r[n++ % 4], p[60]; sprintf(p, "/proc/%d/%s", pid, f); int d = open(p, O_RDONLY), l = read(d, b, 99); close(d); b[l > 0 ? l : 0] = 0; b[strcspn(b, "\n")] = 0; return b; }
static int put(const char *f, const char *s) { int d = open(f, O_WRONLY), r = E(write(d, s, strlen(s))); close(d); return r; }
static const char *wx(void) { void *p = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); int r = E(mprotect(p, 4096, 5)); munmap(p, 4096); return oks(r); }
static void state(int pid) {
    printf(" mdwe %d", prctl(PR_GET_MDWE, 0, 0, 0, 0)), printf(" write-to-exec %s", wx()), printf(" thp-off %d", prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0)), printf(" merge %d", E(prctl(PR_GET_MEMORY_MERGE, 0, 0, 0, 0)));
    printf(" filter %s", get(pid, "coredump_filter")), printf(" oom %s", get(pid, "oom_score_adj")), printf(" oom_adj %s", get(pid, "oom_adj")); char n[17]; prctl(PR_GET_NAME, n); printf(" slack %d", prctl(PR_GET_TIMERSLACK)); printf(" dumpable %d\n", prctl(PR_GET_DUMPABLE)); fflush(stdout);
}
static void set(void) {
    int r = 0; switch (what) {
    case 0: r = E(prctl(PR_SET_MDWE, 1, 0, 0, 0)); break;
    case 1: r = E(prctl(PR_SET_MDWE, 3, 0, 0, 0)); break;
    case 2: r = E(prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0)); break;
    case 3: r = E(prctl(PR_SET_MEMORY_MERGE, 1, 0, 0, 0)); break;
    case 4: r = put("/proc/self/coredump_filter", "0x7f"); break;
    case 5: r = put("/proc/self/oom_score_adj", "300"); break;
    case 6: r = E(prctl(PR_SET_TIMERSLACK, 12345)); break;
    }
    if (r < 0) printf("  set: %s\n", oks(r)), fflush(stdout);
}
static int kid(void *x) { set(); step = 2; if (x) until(3); _exit(0); }
static int late(void *x) { until(1), printf("  the other after:"), state(getpid()), _exit(0); }
static int execs(void *x) { set(), execl("/proc/self/exe", "x", "show", NULL), _exit(1); }
int main(int c, char **v) {
    if (c > 1) { printf("  after an exec:"), state(getpid()), _exit(0); }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    static const char *const n[] = {"no new executable memory", "the same, not inherited", "no huge pages", "merging", "core dump filter", "oom_score_adj", "timer slack"}; int st;
    puts("case: at first"), printf("  main:"), state(getpid());
    for (what = 0; what < 7; what++) {
        printf("case: %s\n", n[what]), fflush(stdout);
        for (int j = 0; j < 5; j++) {
            int u = fork(); if (!u) {
                step = 0; int k; static const char *const h[] = {"a clone sets it", "a vfork child sets it", "a fork sets it", "the parent sets it", "a vfork child sets it and execs"};
                if (j == 0) k = clone(kid, sk + 65000, CLONE_VM | SIGCHLD, 0), until(2);
                if (j == 1) k = clone(kid, sk + 65000, CLONE_VM | CLONE_VFORK | SIGCHLD, 0);
                if (j == 2) { k = fork(); if (!k) kid(0); }
                if (j == 3) k = clone(late, sk + 65000, CLONE_VM | SIGCHLD, 0), set(), step = 1;
                if (j == 4) k = clone(execs, sk + 65000, CLONE_VM | CLONE_VFORK | SIGCHLD, 0);
                waitpid(k, &st, 0), printf("  %s:", h[j]), state(getpid()), _exit(0);
            }
            waitpid(u, &st, 0);
        }
    }
    puts("TEST PASS mmshare"), fflush(stdout);
}
