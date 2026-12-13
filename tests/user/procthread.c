// /proc/PID vs /proc/PID/task/TID: per-thread stat/status/comm/children,
// writable comm, Linux's status fields and order, statm, limits, FDSize.
// Boot-dependent values (pids, sizes, CPU count) are checked, not printed.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static char *slurp(const char *p) {
    static char b[16384];
    int f = open(p, O_RDONLY);
    int n = f < 0 ? -1 : read(f, b, sizeof b - 1);
    if (f >= 0) close(f);
    b[n < 0 ? 0 : n] = 0;
    return b;
}
static long field(const char *text, const char *key) {
    const char *s = strstr(text, key);
    return s ? strtol(s + strlen(key), NULL, 10) : -999;
}
static char *line(const char *text, const char *key, char *out) {
    const char *s = strstr(text, key);
    out[0] = 0;
    if (s) sscanf(s + strlen(key), "%255[^\n]", out);
    return out;
}
static int has(const char *dir, const char *name) {
    DIR *d = opendir(dir);
    struct dirent *e;
    int r = 0;
    while (d && (e = readdir(d))) r |= !strcmp(e->d_name, name);
    if (d) closedir(d);
    return r;
}
// stat field n (1-based), after the comm.
static long long stat_field(const char *st, int n) {
    if (n == 1) return strtoll(st, NULL, 10);
    const char *s = strrchr(st, ')') + 2;
    for (int i = 3; i < n; i++) s = strchr(s, ' ') + 1;
    return strtoll(s, NULL, 10);
}

static pid_t tid2;
static volatile int go;
static int gofd[2];

static void *th(void *a) {
    (void)a;
    tid2 = syscall(SYS_gettid);
    char x;
    // Blocked (state S) until main is done sampling the thread.
    while (read(gofd[0], &x, 1) != 1) {
    }
    pid_t c = fork();
    if (!c) {
        pause();
        _exit(0);
    }
    *(pid_t *)a = c;
    go = 2;
    pause();
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    umask(027);
    pid_t child = 0;
    pthread_t t;
    if (pipe(gofd)) return 1;
    pthread_create(&t, 0, th, &child);
    while (!tid2) usleep(1000);
    pid_t me = getpid();
    char p[128], v[256];

    // Names and order of the status fields.
    char *st = slurp("/proc/self/status");
    printf("status fields:");
    for (char *s = st; *s; s = strchr(s, '\n') + 1) {
        printf(" %.*s", (int)(strchr(s, ':') - s), s);
        if (!strchr(s, '\n')) break;
    }
    printf("\nUmask %s State %s Kthread %s THP %s\n", line(st, "Umask:\t", v), line(st, "State:\t", p),
           line(st, "Kthread:\t", p + 64), line(st, "THP_enabled:\t", p + 96));
    printf("Tgid == Pid == getpid: %d\n", field(st, "Tgid:\t") == me && field(st, "\nPid:\t") == me);
    long rss = field(st, "VmRSS:\t"), anon = field(st, "RssAnon:\t"), file = field(st, "RssFile:\t"),
         shm = field(st, "RssShmem:\t");
    printf("VmRSS == RssAnon + RssFile + RssShmem: %d\n", rss == anon + file + shm);
    printf("VmSize == VmPeak: %d, VmHWM >= VmRSS: %d\n", field(st, "VmSize:\t") == field(st, "VmPeak:\t"),
           field(st, "VmHWM:\t") >= rss);
    long exe = field(st, "VmExe:\t"), data = field(st, "VmData:\t"), stk = field(st, "VmStk:\t");
    printf("SigQ limit == RLIMIT_SIGPENDING: ");
    struct rlimit rl;
    getrlimit(RLIMIT_SIGPENDING, &rl);
    line(st, "SigQ:\t", v);
    printf("%d\n", atol(strchr(v, '/') + 1) == (long)rl.rlim_cur);
    printf("FDSize %ld", field(st, "FDSize:\t"));
    dup2(0, 100);
    printf(" fd 100: %ld", field(slurp("/proc/self/status"), "FDSize:\t"));
    dup2(0, 300);
    printf(" fd 300: %ld\n", field(slurp("/proc/self/status"), "FDSize:\t"));
    close(100);
    close(300);
    line(st, "Cpus_allowed:\t", v);
    line(st, "Cpus_allowed_list:\t", p);
    cpu_set_t cs;
    sched_getaffinity(0, sizeof cs, &cs);
    long n = CPU_COUNT(&cs);
    char want[64];
    sprintf(want, "%lx", (1L << n) - 1);
    char wl[16];
    sprintf(wl, n == 1 ? "0" : "0-%ld", n - 1);
    printf("Cpus_allowed matches affinity: %d %d\n", !strcmp(v, want), !strcmp(p, wl));
    printf("Mems_allowed_list %s\n", line(st, "Mems_allowed_list:\t", v));

    // statm agrees with status (kB / 4).
    // Sampled until two statm reads around status agree (pages fault in).
    long sz, res, shared, text, lib, dat, dt, res2, sh2;
    char stbuf[16384];
    for (int tries = 0; tries < 100; tries++) {
        sscanf(slurp("/proc/self/statm"), "%ld %ld %ld %ld %ld %ld %ld", &sz, &res, &shared, &text, &lib, &dat, &dt);
        strcpy(stbuf, slurp("/proc/self/status"));
        sscanf(slurp("/proc/self/statm"), "%*d %ld %ld", &res2, &sh2);
        if (res == res2 && shared == sh2) break;
    }
    st = stbuf;
    printf("statm: size %d resident %d shared %d text %d lib %ld data %d dt %ld\n",
           sz == field(st, "VmSize:\t") / 4, res == field(st, "VmRSS:\t") / 4,
           shared == (field(st, "RssFile:\t") + field(st, "RssShmem:\t")) / 4, text == exe / 4, lib,
           dat == (data + stk) / 4, dt);

    // Thread directories.
    sprintf(p, "/proc/self/task/%d", tid2);
    printf("process dir: task %d children %d; thread dir: task %d children %d timens_offsets %d\n",
           has("/proc/self", "task"), has("/proc/self", "children"), has(p, "task"), has(p, "children"),
           has(p, "timens_offsets"));
    pthread_setname_np(t, "worker");
    char nm[32];
    pthread_getname_np(t, nm, sizeof nm);
    sprintf(p, "/proc/self/task/%d/comm", me);
    char *mc = slurp(p);
    printf("getname %s; main comm == program name: %d\n", nm,
           !strncmp(mc, program_invocation_short_name, strlen(mc) - 1));
    // The worker may not have blocked yet: wait until it sleeps.
    sprintf(p, "/proc/self/task/%d/stat", tid2);
    for (int i = 0; i < 200 && *(strrchr(slurp(p), ')') + 2) != 'S'; i++) usleep(5000);
    sprintf(p, "/proc/self/task/%d/status", tid2);
    st = slurp(p);
    printf("thread status: Name %s State %s Pid == tid %d NSpid == tid %d Tgid == pid %d\n", line(st, "Name:\t", v),
           line(st, "State:\t", want), field(st, "\nPid:\t") == tid2, field(st, "NSpid:\t") == tid2,
           field(st, "Tgid:\t") == me);
    sprintf(p, "/proc/self/task/%d/stat", tid2);
    char ts[1024];
    strcpy(ts, slurp(p));
    char ps[1024];
    strcpy(ps, slurp("/proc/self/stat"));
    printf("thread stat: pid == tid %d comm %.8s state %c flags %lld wchan %lld exit_signal %lld\n",
           stat_field(ts, 1) == tid2, strchr(ts, '('), *(strrchr(ts, ')') + 2), stat_field(ts, 9),
           stat_field(ts, 35), stat_field(ts, 38));
    printf("process stat: pid %d flags %lld wchan %lld exit_signal %lld threads %lld\n", stat_field(ps, 1) == me,
           stat_field(ps, 9), stat_field(ps, 35), stat_field(ps, 38), stat_field(ps, 20));
    int nf = 2;
    for (char *s = strrchr(ps, ')') + 1; *s; s++) nf += *s == ' ';
    printf("stat fields %d; code/data/stack set: %d\n", nf,
           stat_field(ps, 26) > 0 && stat_field(ps, 27) > stat_field(ps, 26) && stat_field(ps, 45) > 0 &&
               stat_field(ps, 46) > stat_field(ps, 45) && stat_field(ps, 28) > stat_field(ps, 46));
    signal(SIGRTMIN + 3, SIG_IGN);
    strcpy(ps, slurp("/proc/self/stat"));
    printf("sigignore without RT signals: %lld\n", stat_field(ps, 33));

    // comm writes: own thread group only; 15 bytes; up to NUL.
    sprintf(p, "/proc/self/task/%d/comm", tid2);
    int f = open(p, O_WRONLY);
    printf("write comm: %zd", write(f, "a-very-long-thread-name", 23));
    close(f);
    printf(" -> %s", slurp(p));
    f = open(p, O_WRONLY);
    write(f, "nl\n", 3);
    close(f);
    printf("with newline -> [%s]\n", slurp(p));
    pid_t c = fork();
    if (!c) {
        sprintf(p, "/proc/%d/comm", me);
        f = open(p, O_WRONLY);
        errno = 0;
        ssize_t r = write(f, "x", 1);
        printf("other process comm write: %zd errno %d\n", r, errno);
        _exit(0);
    }
    waitpid(c, NULL, 0);

    // children: per creating thread.
    go = 1;
    if (write(gofd[1], "x", 1) != 1) return 1;
    while (go != 2) usleep(1000);
    sprintf(p, "/proc/self/task/%d/children", tid2);
    printf("thread children has child: %d; ", atoi(slurp(p)) == child);
    sprintf(p, "/proc/self/task/%d/children", me);
    printf("main children: [%s]\n", slurp(p));
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);

    // limits and the default rlimits behind them.
    char *lim = slurp("/proc/self/limits");
    printf("limits:\n");
    for (char *s = lim; *s;) {
        char *e = strchr(s, '\n');
        // Name and unit columns; values only for limits not sized from RAM.
        int ram = !strncmp(s, "Max processes", 13) || !strncmp(s, "Max pending signals", 19);
        if (ram)
            printf("%.*s|(RAM)|%.*s\n", 26, s, (int)(e - s - 68), s + 68);
        else
            printf("%.*s\n", (int)(e - s), s);
        s = e + 1;
    }
    struct rlimit a, b2;
    getrlimit(RLIMIT_NPROC, &a);
    getrlimit(RLIMIT_SIGPENDING, &b2);
    printf("NPROC == SIGPENDING: %d\n", a.rlim_cur == b2.rlim_cur && a.rlim_max == b2.rlim_max);
    puts("TEST PASS procthread");
    return 0;
}
