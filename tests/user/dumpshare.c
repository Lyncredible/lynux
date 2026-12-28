// Processes that share memory share whether it may be looked into; and who may
// ask its parent to trace it, across user namespaces and Landlock domains.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/landlock.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ errno = 0; long r_ = (r); errno ? -errno : r_ < 0 ? -1 : 0; })
#define D prctl(PR_GET_DUMPABLE)
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char b[70000], sk[4][65536] __attribute__((aligned(16))); static int word = 7, what, ns, res[8]; static volatile int step, *go;
static void until(volatile int *p, int n) { for (int i = 0; *p < n && i < 20000; i++) usleep(500); }
static void user(int u) { syscall(SYS_setgroups, 0, 0), syscall(SYS_setresgid, u, u, u), syscall(SYS_setresuid, u, u, u); }
static void put(const char *f, const char *s) { int d = open(f, O_WRONLY); write(d, s, strlen(s)), close(d); }
static void sandbox(void) {
    struct landlock_ruleset_attr a = {.handled_access_fs = LANDLOCK_ACCESS_FS_MAKE_SOCK};
    int r = syscall(SYS_landlock_create_ruleset, &a, sizeof a, 0); prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); if (r < 0 || syscall(SYS_landlock_restrict_self, r, 0)) printf("  landlock %m\n");
}
static int kid(void *x) {
    res[0] = D;
    switch (what) {
    case 0: prctl(PR_SET_DUMPABLE, 0); break;
    case 1: until(&step, 1), res[1] = D, prctl(PR_SET_DUMPABLE, 1); break;
    case 2: user(1000); break;
    case 3: execl("/proc/self/exe", "x", "show", NULL); break;
    case 4: prctl(PR_SET_DUMPABLE, 0), execl("/proc/self/exe", "x", "show", NULL); break;
    case 5: res[2] = E(setns(ns, CLONE_NEWUSER)); break;
    case 6: res[2] = E(unshare(CLONE_NEWUSER)); break;
    case 7: { int k = fork(); if (!k) prctl(PR_SET_DUMPABLE, 0), _exit(0); waitpid(k, 0, 0); break; }
    }
    res[3] = D; if (step < 3) step = 2; until(&step, 3); res[4] = D; _exit(0);
}
static const char *look(int k) {
    int x; struct iovec l = {&x, 4}, m = {&word, 4}; int p[2], st; static char r[40]; pipe(p); int u = fork();
    if (!u) { user(1000); prctl(PR_SET_DUMPABLE, 1); strcpy(b, oks(E(process_vm_readv(k, &l, 1, &m, 1, 0)))); write(p[1], b, 39), _exit(0); }
    read(p[0], r, 39), waitpid(u, &st, 0), close(p[0]), close(p[1]); return r;
}
int main(int c, char **v) {
    if (c > 1) { printf("  the program: dumpable %d\n", D), fflush(stdout); _exit(0); }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    int m = memfd_create("go", 0), st; ftruncate(m, 4096), go = mmap(0, 4096, 3, MAP_SHARED, m, 0);
    int keep = fork(); if (!keep) { user(1000), prctl(PR_SET_DUMPABLE, 1), unshare(CLONE_NEWUSER), put("/proc/self/setgroups", "deny"), put("/proc/self/uid_map", "0 1000 1"), put("/proc/self/gid_map", "0 1000 1"), *go = 1; for (;;) pause(); }
    until(go, 1); sprintf(b, "/proc/%d/ns/user", keep), ns = open(b, O_RDONLY);
    static const char *const n[] = {"undumpable", "dumpable again", "another user", "execs", "undumpable, execs", "joins a namespace", "a namespace of its own", "its child undumpable"}, *const h[] = {"shared memory", "vfork", "fork"};
    puts("case: a child changes it"), fflush(stdout);
    for (int i = 0; i < 8; i++) for (int j = 0; j < 3; j++) {
        if (j == 1 && i == 1) continue;
        fflush(stdout); int u = fork(); if (!u) {
            if (i != 5 && i != 2) user(1000), prctl(PR_SET_DUMPABLE, 1); what = i, step = 0; if (i == 1) prctl(PR_SET_DUMPABLE, 0);
            if (j == 1) step = 3; int k = clone(kid, sk[0] + 65000, (j < 2 ? CLONE_VM : 0) | (j == 1 ? CLONE_VFORK : 0) | SIGCHLD, 0);
            if (j == 1) step = 3; else __sync_val_compare_and_swap(&step, 0, 1); if (j == 2 || i == 3 || i == 4) usleep(200000); else if (!j) until(&step, 2);
            printf("  %s, %s: parent %d", h[j], n[i], D); if (j == 0 && i != 3 && i != 4) printf(", child read %s, parent %s", look(k), look(getpid()));
            if (!j) prctl(PR_SET_DUMPABLE, 1); step = 3; if (j == 2) kill(k, SIGKILL); waitpid(k, &st, 0);
            if (j < 2) printf(", child had %d then %d", res[0], res[3]); if (!j) printf(", once parent sets it %d", res[4]); if (i == 1 && !j) printf(", before %d", res[1]); if (j < 2 && (i == 5 || i == 6)) printf(", call %s", oks(res[2])); puts(""), fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("case: PTRACE_TRACEME"), fflush(stdout);
    static const char *const t[] = {"both outside", "the child in a namespace of its own", "the child in another's namespace", "the parent in a namespace of its own", "both inside", "the parent sandboxed", "the child sandboxed", "both in one sandbox", "each in its own"};
    for (int i = 0; i < 9; i++) {
        int u = fork(); if (!u) {
            int p[2], root = i == 2; pipe(p); if (!root) user(1000), prctl(PR_SET_DUMPABLE, 1); if (i == 4) unshare(CLONE_NEWUSER); if (i == 7) sandbox();
            int k = fork(); if (!k) { read(p[0], b, 1); if (i == 1) unshare(CLONE_NEWUSER); if (i == 2) setns(ns, CLONE_NEWUSER); if (i == 6 || i == 8) sandbox(); printf("  %s: %s\n", t[i], oks(E(ptrace(PTRACE_TRACEME, 0, 0, 0)))), fflush(stdout), _exit(0); }
            if (i == 3) unshare(CLONE_NEWUSER); if (i == 5 || i == 8) sandbox(); write(p[1], b, 1), waitpid(k, &st, 0), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    kill(keep, SIGKILL), puts("TEST PASS dumpshare"), fflush(stdout);
}
