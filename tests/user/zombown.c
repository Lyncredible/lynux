// Who owns a zombie's /proc entries, what its user may open, its policy in
// stat; an exec by another thread after the first ended; links held by O_PATH.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static const char *const names[] = {".", "status", "stat", "comm", "cmdline", "environ", "auxv", "mem", "pagemap", "maps", "io", "syscall", "stack", "sched", "limits", "oom_score_adj", "clear_refs", "fd", "fdinfo", "task", "ns", "net", "attr", "map_files", "exe", "cwd", "ns/user", "uid_map", "mounts", "wchan", "timerslack_ns"};
#define N (sizeof names / sizeof *names)
static char b[9000];
static const char *err(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char *rd(int k, const char *n) { char p[60]; sprintf(p, "/proc/%d/%s", k, n); int f = open(p, O_RDONLY), r = read(f, b, 8999); close(f); b[r < 0 ? 0 : r] = 0; return b; }
static void owners(int k) {
    char p[80];
    for (int i = 0; i < N; i++) {
        struct stat s = {0};
        sprintf(p, "/proc/%d/%s", k, names[i]);
        int r = E(lstat(p, &s)), f = E(open(p, O_RDONLY | O_NONBLOCK)), n = f < 0 || S_ISDIR(s.st_mode) || i > 23 && i < 27 ? 0 : E(read(f, b, 8));
        printf("%s%s %d %o %s %s", i % 5 ? ", " : i ? "\n  " : "  ", names[i], r ? r : s.st_uid, s.st_mode & 07777, err(f), err(n));
        if (f >= 0) close(f);
    }
    puts("");
}
static void sched(int k) {
    char *s = strrchr(rd(k, "stat"), ')'); int n = 3;
    for (char *t = strtok(s + 2, " "); t; t = strtok(0, " "), n++) if (n == 18 || n == 19 || n == 40 || n == 41) printf(" %s", t);
    puts("");
}
static void show(int k) {
    char c[40]; strcpy(c, rd(k, "comm")), c[strcspn(c, "\n")] = 0;
    if (strcmp(c, "before")) strcpy(c, "new");
    char *t = strstr(rd(k, "status"), "Threads:");
    int th = t ? atoi(t + 8) : -1; char st = *(strstr(b, "State:") + 7);
    char p[60]; sprintf(p, "/proc/%d/task", k); struct stat s; stat(p, &s);
    printf("  comm %s, state %c, threads %d, task/ links %d, cmdline %s\n", c, st, th, (int)s.st_nlink, rd(k, "cmdline"));
}
static void *execs(void *a) { usleep(150000); char *v[] = {"ttt", "sleep", 0}; execve("/proc/self/task/self/exe", v, environ); execve((char *)a, v, environ); _exit(9); }
int main(int c, char **v) {
    if (c > 1) { sleep(20); return 0; }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    siginfo_t s;
    char self[200] = {0};
    readlink("/proc/self/exe", self, 199);
    fflush(stdout);
    if (!fork()) {
        setgid(1000), setuid(1000), prctl(PR_SET_DUMPABLE, 1);
        int k = fork();
        if (!k) for (;;) pause();
        puts("case: a user's own, alive"), usleep(30000), owners(k);
        kill(k, SIGKILL), waitid(P_PID, k, &s, WEXITED | WNOWAIT);
        puts("case: ended"), owners(k), fflush(stdout), _exit(0);
    }
    wait(0);
    puts("case: policy and nice"), fflush(stdout);
    for (int i = 0; i < 2; i++) {
        int k = fork();
        if (!k) { struct sched_param q = {5}; if (i) sched_setscheduler(0, SCHED_FIFO, &q); else setpriority(0, 0, 7); for (;;) pause(); }
        usleep(50000), printf("  alive"), sched(k), kill(k, SIGKILL), waitid(P_PID, k, &s, WEXITED | WNOWAIT), printf("  ended"), sched(k), fflush(stdout), waitpid(k, 0, 0);
    }
    puts("case: another thread execs after the first ended"), fflush(stdout);
    int k = fork();
    if (!k) { pthread_t t; prctl(PR_SET_NAME, "before"), pthread_create(&t, 0, execs, self), syscall(SYS_exit, 0); }
    usleep(80000), show(k), usleep(200000), show(k), kill(k, SIGKILL), waitpid(k, 0, 0);
    puts("case: links by O_PATH, the number then another's"), fflush(stdout);
    static const char *const l[] = {"ns/user", "ns/pid", "ns/uts", "exe", "cwd", "root"};
    if (!(k = fork())) for (;;) pause();
    int f[6], again = 0; char p[80];
    for (int i = 0; i < 6; i++) sprintf(p, "/proc/%d/%s", k, l[i]), f[i] = open(p, O_PATH | O_NOFOLLOW);
    kill(k, SIGKILL), waitid(P_PID, k, &s, WEXITED | WNOWAIT);
    printf(" "); for (int i = 0; i < 6; i++) printf(" %s %s", l[i], err(E(readlinkat(f[i], "", b, 99))));
    waitpid(k, 0, 0);
    printf("\n "); for (int i = 0; i < 6; i++) printf(" %s %s", l[i], err(E(readlinkat(f[i], "", b, 99))));
    for (int n = 0; n < 50 && !again; n++) {
        int g = open("/proc/sys/kernel/ns_last_pid", O_WRONLY); sprintf(p, "%d", k - 1), write(g, p, strlen(p)), close(g);
        fflush(stdout); int d = fork(); if (!d) for (;;) pause();
        if (d == k) again = 1; else kill(d, SIGKILL), waitpid(d, 0, 0);
    }
    printf("\n  again %d:", again); for (int i = 0; i < 6; i++) printf(" %s %s", l[i], err(E(readlinkat(f[i], "", b, 99))));
    kill(k, SIGKILL), puts("\nTEST PASS zombown"), fflush(stdout);
}
