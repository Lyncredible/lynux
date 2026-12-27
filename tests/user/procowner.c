// The owner of an open /proc/PID entry: as when its path was last looked up,
// but for the directories.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static const char *const n[] = {"status", "stat", "comm", "uid_map", "mounts", "mountinfo", "maps", "io", "environ", "clear_refs", "timerslack_ns", "attr/current", "net/dev", "task/%d/comm", "fdinfo/0", "exe", "cwd", "fd/0", "ns/uts", ".", "task", "task/%d", "fd", "fdinfo", "ns", "attr", "net", "map_files"};
#define N (sizeof n / sizeof *n)
static int f[N];
static char *path(int k, int i) { static char p[90]; char q[40]; sprintf(q, n[i], k), sprintf(p, "/proc/%d/%s", k, q); return p; }
static void opens(int k, int fl) { for (int i = 0; i < N; i++) f[i] = E(open(path(k, i), (i >= 15 && i < 19 ? O_PATH | O_NOFOLLOW : fl))); }
static void own(const char *w) {
    printf("  %s:", w);
    for (int i = 0; i < N; i++) { struct stat s = {0}; int r = f[i] < 0 ? f[i] : E(fstatat(f[i], "", &s, AT_EMPTY_PATH)); printf(" %s %d", n[i], r ? r : s.st_uid); }
    puts("");
}
static void looks(int k) { struct stat s; for (int i = 0; i < N; i++) lstat(path(k, i), &s); }
static void closes(void) { for (int i = 0; i < N; i++) if (f[i] >= 0) close(f[i]); }
static int kid(int uid) { int k = fork(); if (!k) { if (uid) setgid(uid), setuid(uid); prctl(PR_SET_DUMPABLE, 1); for (;;) pause(); } usleep(50000); return k; }
static volatile sig_atomic_t got; static void h(int s) { got = 1; }
int main() {
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    siginfo_t s;
    for (int m = 0; m < 2; m++) {
        printf("case: a user's process ends, %s\n", m ? "opened by O_PATH" : "opened"), fflush(stdout);
        int k = kid(1000);
        opens(k, m ? O_PATH : O_RDONLY), own("alive");
        kill(k, SIGKILL), waitid(P_PID, k, &s, WEXITED | WNOWAIT), own("ended");
        looks(k), own("ended, looked up"), waitpid(k, 0, 0), own("gone"), closes();
    }
    puts("case: it changes its user"), fflush(stdout);
    int k = fork();
    if (!k) { signal(SIGUSR1, h); while (!got) usleep(1000); setgid(1000), setuid(1000), prctl(PR_SET_DUMPABLE, 1); for (;;) pause(); }
    usleep(50000), opens(k, O_RDONLY), own("before"), kill(k, SIGUSR1), usleep(50000), own("after"), looks(k), own("looked up"), kill(k, SIGKILL), waitpid(k, 0, 0), closes();
    puts("case: it stops being dumpable"), fflush(stdout);
    k = fork();
    if (!k) { signal(SIGUSR1, h), setgid(1000), setuid(1000), prctl(PR_SET_DUMPABLE, 1); while (!got) usleep(1000); prctl(PR_SET_DUMPABLE, 0); for (;;) pause(); }
    usleep(50000), opens(k, O_RDONLY), own("before"), kill(k, SIGUSR1), usleep(50000), own("after"), looks(k), own("looked up"), kill(k, SIGKILL), waitpid(k, 0, 0), closes();
    puts("TEST PASS procowner"), fflush(stdout);
}
