// The contents a zombie's /proc entries show.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static char b[9000];
static char *rd(int k, const char *n) { char p[60]; sprintf(p, "/proc/%d/%s", k, n); int f = open(p, O_RDONLY), r = read(f, b, 8999); close(f); if (r < 0) return "error"; b[r] = 0; char *e = strchr(b, '\n'); if (e) *e = 0; return b; }
static void show(int k) {
    printf("  comm %s", rd(k, "comm")), printf(", syscall %.3s", rd(k, "syscall")), printf(", loginuid %s", rd(k, "loginuid")), printf(", sessionid %s", rd(k, "sessionid")), printf(", timerslack %s", rd(k, "timerslack_ns"));
    long long a = 0, w = 0, n = 0;
    sscanf(rd(k, "schedstat"), "%lld %lld %lld", &a, &w, &n);
    printf(", ran %d, runs %d", a > 20000000, n > 0);
    char *s = rd(k, "sched"); s = strstr(s, " ("); printf(", sched%s\n", s ? strstr(s, ", #") : "?");
}
static const char *const names[] = {"environ", "auxv", "status", "personality", "limits", "sched", "autogroup", "timens_offsets", "comm", "syscall", "cmdline", "stat", "statm", "maps", "children", "numa_maps", "mem", "mounts", "mountinfo", "mountstats", "clear_refs", "smaps", "smaps_rollup", "pagemap", "wchan", "stack", "schedstat", "cgroup", "oom_score", "oom_adj", "oom_score_adj", "loginuid", "sessionid", "coredump_filter", "io", "uid_map", "gid_map", "projid_map", "setgroups", "timers", "timerslack_ns", "attr/current", "net/dev"};
static const char *const dirs[] = {"", "task", "fd", "fdinfo", "ns", "attr", "map_files", "net"};

#define N (sizeof names / sizeof *names)
static const char *err(int r) { return r > 0 ? "data" : r ? strerrorname_np(-r) : "0"; }
static void all(int k) {
    char p[80];
    for (int i = 0; i < N; i++) { sprintf(p, "/proc/%d/%s", k, names[i]); int f = open(p, O_RDONLY); printf("%s%s ", i % 8 ? ", " : i ? "\n  " : "  ", names[i]); if (f < 0) printf("open %s", err(-errno)); else { int r = read(f, b, 8999); printf("%s", err(r < 0 ? -errno : r)); } close(f); }
    printf("\n ");
    static const char *const l[] = {"exe", "cwd", "root", "ns/net", "ns/user", "ns/pid", "ns/mnt"};
    for (int i = 0; i < 7; i++) { sprintf(p, "/proc/%d/%s", k, l[i]); int r = readlink(p, b, 99); printf(" %s %s", l[i], err(r < 0 ? -errno : r)); }
    for (int i = 0; i < 8; i++) { sprintf(p, "/proc/%d/%s", k, dirs[i]); int f = open(p, O_RDONLY | O_DIRECTORY), n = -errno, r; if (f >= 0) { n = 0; while ((r = syscall(SYS_getdents64, f, b, 8000)) > 0) for (int o = 0; o < r; o += *(short *)(b + o + 16)) n++; if (r) n = -errno; } if (i && i != 7) printf(" %s/ %d", dirs[i], n); if (i == 7) printf(" net/ %s", n < 0 ? err(n) : "listed"); close(f); }
    puts("");
    sprintf(p, "/proc/%d/status", k);
    int f = open(p, O_RDONLY), r = read(f, b, 8999), n = 0;
    close(f), b[r] = 0;
    for (char *t = strtok(b, "\n"); t; t = strtok(0, "\n")) {
        char *v = strchr(t, '\t');
        int c = v - t;
        if (!strncmp(t, "Cpus", 4) || !strncmp(t, "Mems", 4) || strstr(t, "ctxt") || strstr(t, "Spec") || !strncmp(t, "SigQ", 4)) v = " ?";
        else if (v && atoi(v + 1) == k) v = " k";
        else if (v && !strncmp(t, "PPid", 4) && atoi(v + 1) == getpid()) v = " me";
        printf("%s%.*s %s", n % 6 ? ", " : n ? "\n  " : "  ", c, t, v ? v + 1 : ""), n++;
    }
    puts("");
    char *q = rd(k, "stat");
    q = strchr(q, '('), n = 2;
    for (char *t = strtok(q, " "); t; t = strtok(0, " "), n++) {
        int skip = n == 10 || n == 12 || n >= 14 && n <= 17 || n == 22 || n == 39, v = atoi(t);
        printf(" %s%s", n == 2 ? " " : "", skip ? "?" : v == k ? "k" : n == 4 && v == getpid() ? "me" : t);
    }
    puts("");
}
static void burn(void) { for (clock_t c = clock(); clock() - c < 40000;); }
static void *other(void *a) { prctl(PR_SET_NAME, "second"); usleep(1500000); return 0; }
int main() {
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    mkdir("/tmp", 0777), mkdir("/tmp/cg", 0755), mount("cg", "/tmp/cg", "cgroup2", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    siginfo_t s;
    for (int i = 0; i < 3; i++) {
        puts(i == 2 ? "case: the first thread ended before another" : i ? "case: killed" : "case: ended"), fflush(stdout);
        int k = fork();
        if (!k) {
            prctl(PR_SET_NAME, "named"), prctl(PR_SET_TIMERSLACK, 77777);
            close(0); int f = open("/proc/self/loginuid", O_WRONLY); if (i == 1) write(f, "5", 1);
            pthread_t t;
            burn();
            if (i == 2) pthread_create(&t, 0, other, 0), syscall(SYS_exit, 0);
            if (i) for (;;) pause();
            _exit(3);
        }
        // Until it pauses, or its first thread is gone.
        for (int n = 0; i && n < 5000 && (i == 1 ? strncmp(rd(k, "syscall"), "34 ", 3) : !strstr(rd(k, "stat"), ") Z")); n++) usleep(2000);
        if (i) show(k);
        if (i == 2) all(k);
        if (i == 1) kill(k, SIGKILL);
        waitid(P_PID, k, &s, WEXITED | WNOWAIT), show(k), all(k), waitpid(k, 0, 0);
    }
    puts("TEST PASS zomb"), fflush(stdout);
}
