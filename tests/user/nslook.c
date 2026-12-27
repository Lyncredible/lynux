// A process that joins another's user namespace: those with every capability
// there may not look into it until it has run a program there.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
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
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char b[70000]; static int word = 7; static volatile int *go;
static void until(int n) { for (int i = 0; *go < n && i < 20000; i++) usleep(500); }
static void put(const char *f, const char *s) { int d = open(f, O_WRONLY); if (write(d, s, strlen(s)) < 0) printf("  %s: %m\n", f); close(d); }
static void user(int u) { setgroups(0, 0), setresgid(u, u, u), setresuid(u, u, u), prctl(PR_SET_DUMPABLE, 1); }
static void about(const char *n) { int s = -1; prctl(PR_GET_PDEATHSIG, &s); printf("  %s: dumpable %d, death signal %d", n, prctl(PR_GET_DUMPABLE), s), fflush(stdout); }
static void looks(int k) {
    char p[60]; int x, st; struct iovec l = {&x, 4}, m = {&word, 4}; struct stat s;
    static const char *const n[] = {"mem", "maps", "exe"};
    for (int i = 0; i < 3; i++) sprintf(p, "/proc/%d/%s", k, n[i]), printf(" %s %s", n[i], oks(E(open(p, O_RDONLY))));
    sprintf(p, "/proc/%d/stat", k), stat(p, &s);
    printf(" owner %d, readv %s, getfd %s,", s.st_uid, oks(E(process_vm_readv(k, &l, 1, &m, 1, 0))), oks(E(syscall(SYS_pidfd_getfd, syscall(SYS_pidfd_open, k, 0), 0, 0))));
    int r = E(ptrace(PTRACE_ATTACH, k, 0, 0)); if (r >= 0) waitpid(k, &st, __WALL), ptrace(PTRACE_DETACH, k, 0, 0); printf(" attach %s\n", oks(r)), fflush(stdout);
}
int main(int c, char **v) {
    if (c > 1) { go = mmap(0, 4096, 3, MAP_SHARED, 9, 0); if (strstr(v[1], "then-undump")) prctl(PR_SET_DUMPABLE, 0); about(v[1]), *go += 1; for (;;) pause(); }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0), chmod("/tmp", 0777);
    if (fork()) { while (wait(0) > 0); return 0; }
    int m = memfd_create("go", 0); ftruncate(m, 4096), dup2(m, 9), go = mmap(0, 4096, 3, MAP_SHARED, m, 0);
    char self[200] = {0}; readlink("/proc/self/exe", self, 199); int n, st;
    static const char *const f[] = {"/tmp/plain", "/tmp/roots", "/tmp/theirs", "/tmp/suid1000", "/tmp/others"};
    for (int s = 0; s < 5; s++) { int in = open(self, O_RDONLY), out = open(f[s], O_CREAT | O_WRONLY, 0755); while ((n = read(in, b, 65536)) > 0) write(out, b, n); close(in), close(out); }
    chmod(f[1], 0711), chown(f[2], 1000, 1000), chmod(f[2], 0111), chown(f[3], 1000, 1000), chmod(f[3], 04755), chown(f[4], 3000, 3000), chmod(f[4], 0711);
    int keep = fork(); // the namespace, of user 1000
    if (!keep) { user(1000); if (unshare(CLONE_NEWUSER)) printf("  unshare %m\n"); put("/proc/self/setgroups", "deny"), put("/proc/self/uid_map", "0 1000 1"), put("/proc/self/gid_map", "0 1000 1"); *go = 1; for (;;) pause(); }
    until(1); char p[60]; sprintf(p, "/proc/%d/ns/user", keep); int ns = open(p, O_RDONLY);
    static const struct { const char *n; int uid, join, exec, set; } t[] = {
        {"root-joins", 0, 1, -1}, {"root-joins,-then-dumpable", 0, 1, -1, 1}, {"root-joins,-execs", 0, 1, 0}, {"root-joins,-execs-root's-unreadable", 0, 1, 1},
        {"the-owner-joins", 1000, 1, -1}, {"the-owner-joins,-undumpable", 1000, 1, -1, 2}, {"the-owner-joins,-execs-its-unreadable", 1000, 1, 2}, {"its-own-namespace", 1000, 2, -1}, {"its-own-namespace,-undumpable-before", 1000, 2, -1, 3},
        {"another-user's-own", 2000, 2, -1}, {"undumpable,-execs", 1000, 1, 0, 2},
        {"the-owner-joins,-execs-another's-unreadable", 1000, 1, 4}, {"its-own-namespace,-execs", 1000, 2, 0}, {"its-own-namespace,-execs-another's-unreadable", 1000, 2, 4}, {"no-namespace,-execs-its-unreadable", 1000, 0, 2}, {"no-namespace,-execs-unreadable", 1000, 0, 4}, {"root,-no-namespace,-execs-unreadable", 0, 0, 4},
        {"the-owner-joins,-execs,-then-undumpable", 1000, 1, 0}, {"root-joins,-execs,-then-undumpable", 0, 1, 0}};
    for (int w = 0; w < 2; w++) {
        printf("case: seen from %s\n", w ? "outside, by their user" : "inside, with every capability"), fflush(stdout);
        for (int i = 0; i < 19; i++) {
            *go = 1; int k = fork();
            if (!k) {
                if (t[i].uid) user(t[i].uid); prctl(PR_SET_PDEATHSIG, SIGUSR1); if (t[i].set == 3) prctl(PR_SET_DUMPABLE, 0);
                if (!t[i].join) ; else if (t[i].join == 1 ? setns(ns, CLONE_NEWUSER) : unshare(CLONE_NEWUSER)) printf("  join %m\n");
                if (t[i].exec < 0 && t[i].set != 1) about(t[i].n); if (t[i].set == 1) prctl(PR_SET_DUMPABLE, 1), about(t[i].n); if (t[i].set == 2) prctl(PR_SET_DUMPABLE, 0);
                if (t[i].exec >= 0) execl(f[t[i].exec], "x", t[i].n, NULL), printf("  exec %m\n");
                *go = 2; for (;;) pause();
            }
            until(2); int u = fork(); if (!u) { user(1000); if (!w && setns(ns, CLONE_NEWUSER)) printf("  setns %m\n"); looks(k), _exit(0); }
            waitpid(u, &st, 0), kill(k, SIGKILL), waitpid(k, 0, 0);
        }
    }
    puts("case: ids that change in an exec, but end the same"), fflush(stdout);
    for (int i = 0; i < 3; i++) {
        *go = 1; int k = fork();
        if (!k) { setgroups(0, 0), setresgid(1000, 1000, 1000), setresuid(1000, i == 1 ? 1000 : 2000, i == 2 ? 1000 : 2000), prctl(PR_SET_DUMPABLE, 1), prctl(PR_SET_PDEATHSIG, SIGUSR1); execl(f[i == 2 ? 0 : 3], "x", i == 0 ? "effective-2000-to-1000" : i == 1 ? "all-1000" : "effective-2000-stays", NULL); _exit(1); }
        until(2); int u = fork(); if (!u) { user(1000), looks(k), _exit(0); } waitpid(u, &st, 0), kill(k, SIGKILL), waitpid(k, 0, 0);
    }
    kill(keep, SIGKILL), puts("TEST PASS nslook"), fflush(stdout);
}
