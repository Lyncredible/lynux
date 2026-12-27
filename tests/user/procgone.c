// Files and directories of /proc/PID, /proc/PID/task/TID and /proc/TID held open past the end of what they show.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static volatile int *sh;
static const char *const names[] = {"environ", "auxv", "status", "personality", "limits", "sched", "autogroup", "timens_offsets", "comm", "syscall", "cmdline", "stat", "statm", "maps", "children", "numa_maps", "mem", "mounts", "mountinfo", "mountstats", "clear_refs", "smaps", "smaps_rollup", "pagemap", "stack", "schedstat", "cgroup", "oom_score", "oom_adj", "oom_score_adj", "loginuid", "sessionid", "coredump_filter", "io", "uid_map", "gid_map", "projid_map", "setgroups", "timers", "timerslack_ns", "arch_status", "attr/current", "net/dev"};
static const char *const dirs[] = {"", "task", "fd", "fdinfo", "ns", "attr", "map_files", "net"};
#define N (sizeof names / sizeof *names)
static void *thread(void *a) { sh[1] = gettid(); while (!sh[2]) usleep(1000); syscall(SYS_exit, 0); return 0; }
static const char *err(int r) { static char o[8][20]; static int i; i = (i + 1) % 8; return r >= 0 ? r ? "data" : "0" : (sprintf(o[i], "%s", strerrorname_np(-r)), o[i]); }
static void go(const char *what, const char *base, void (*end)(void)) {
    static char b[70000];
    int fd[N], half[N], d[8], self;
    char p[100];
    printf("case: %s\n", what);
    for (int i = 0; i < N; i++) sprintf(p, "%s/%s", base, names[i]), fd[i] = E(open(p, O_RDONLY)), half[i] = E(open(p, O_RDONLY)), half[i] >= 0 ? read(half[i], b, 1) : 0;
    for (int i = 0; i < 8; i++) sprintf(p, "%s/%s", base, dirs[i]), d[i] = E(open(p, O_RDONLY | O_DIRECTORY));
    end();
    for (int i = 0; i < N; i++) {
        int r = fd[i] < 0 ? fd[i] : E(read(fd[i], b, sizeof b)), h = half[i] < 0 ? half[i] : E(read(half[i], b, sizeof b));
        struct stat s;
        printf("%s%s %s %s", i % 5 ? ", " : i ? "\n  " : "  ", names[i], err(r), err(h));
        if (fd[i] >= 0 && i < 2) printf(" fstat %s", err(E(fstat(fd[i], &s))));
        close(fd[i]), close(half[i]);
    }
    puts("");
    for (int i = 0; i < 8; i++) {
        struct stat s;
        if (d[i] < 0) { printf("  %s: open %s\n", *dirs[i] ? dirs[i] : ".", err(d[i])); continue; }
        printf("  %s: list %s", *dirs[i] ? dirs[i] : ".", err(E(syscall(SYS_getdents64, d[i], b, sizeof b)))), printf(", stat %s", err(E(fstat(d[i], &s)))), printf(", stat of . %s", err(E(fstatat(d[i], ".", &s, 0))));
        printf(", openat stat %s", err(E(openat(d[i], "stat", O_RDONLY)))), printf(", nothing %s", err(E(openat(d[i], "nothing", O_RDONLY)))), printf(", .. %s\n", err(E(fstatat(d[i], "..", &s, 0)))), close(d[i]);
    }
}
static int k;
static void endthread(void) { sh[2] = 1, usleep(50000); }
static void endall(void) { kill(k, SIGKILL), waitpid(k, 0, 0); }
static void zombie(void) { siginfo_t s; kill(k, SIGKILL), waitid(P_PID, k, &s, WEXITED | WNOWAIT); }
int main() {
    static char out[65536];
    setvbuf(stdout, out, _IOFBF, sizeof out);
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    mkdir("/tmp", 0777), mkdir("/tmp/cg", 0755), mount("cg", "/tmp/cg", "cgroup2", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    sh = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char p[80];
    for (int i = 0; i < 4; i++) {
        sh[1] = sh[2] = 0, fflush(stdout);
        if (!(k = fork())) { pthread_t x; pthread_create(&x, 0, thread, 0); for (;;) pause(); }
        while (!sh[1]) usleep(1000);
        usleep(20000);
        if (i == 0) sprintf(p, "/proc/%d/task/%d", k, sh[1]), go("a thread, in task", p, endthread);
        if (i == 1) sprintf(p, "/proc/%d", sh[1]), go("a thread, by its number", p, endthread);
        if (i == 2) sprintf(p, "/proc/%d", k), go("a process", p, endall);
        if (i == 3) sprintf(p, "/proc/%d", k), go("a zombie", p, zombie);
        endall();
    }
    puts("case: a directory as a pidfd");
    fflush(stdout);
    if (!(k = fork())) for (;;) pause();
    sprintf(p, "/proc/%d", k);
    int d = open(p, O_DIRECTORY), o = open(p, O_PATH), f = openat(d, "stat", O_RDONLY);
    siginfo_t s;
    printf("  signal 0: %d", E(syscall(SYS_pidfd_send_signal, d, 0, 0, 0))), printf(", O_PATH %d", E(syscall(SYS_pidfd_send_signal, o, 0, 0, 0))), printf(", a file %d", E(syscall(SYS_pidfd_send_signal, f, 0, 0, 0))), sprintf(p, "/proc/%d/task", k), printf(", task %d", E(syscall(SYS_pidfd_send_signal, open(p, O_RDONLY), 0, 0, 0))), sprintf(p, "/proc/%d/task/%d", k, k), printf(", task/TID %d", E(syscall(SYS_pidfd_send_signal, open(p, O_RDONLY), 0, 0, 0))), printf(", /proc %d\n", E(syscall(SYS_pidfd_send_signal, open("/proc", O_RDONLY), 0, 0, 0)));
    printf("  thread flag %d, group flag %d, waitid %d, pidfd_getfd %d\n", E(syscall(SYS_pidfd_send_signal, d, 0, 0, 1)), E(syscall(SYS_pidfd_send_signal, d, 0, 0, 4)), E(waitid(P_PIDFD, d, &s, WEXITED | WNOHANG)), E(syscall(SYS_pidfd_getfd, d, 0, 0)));
    printf("  SIGKILL %d", E(syscall(SYS_pidfd_send_signal, d, SIGKILL, 0, 0))), usleep(20000), printf(", a zombie %d", E(syscall(SYS_pidfd_send_signal, d, 0, 0, 0))), kill(k, SIGKILL), waitpid(k, 0, 0), printf(", after the end %d\n", E(syscall(SYS_pidfd_send_signal, d, 0, 0, 0)));
    puts("TEST PASS procgone"), fflush(stdout);
}
