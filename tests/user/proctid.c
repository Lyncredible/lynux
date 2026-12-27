// /proc/TID of a thread that isn't its process's first: unlisted, but a whole directory.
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
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static volatile int *sh;
static char b[8192];
static int k, t;
static void burn(int ms, clockid_t c) { struct timespec a; do clock_gettime(c, &a); while (a.tv_sec * 1000 + a.tv_nsec / 1000000 < ms); }
static void *thread(void *a) { prctl(PR_SET_NAME, "other"), burn(200, CLOCK_THREAD_CPUTIME_ID), sh[1] = gettid(); while (!sh[2]) usleep(1000); syscall(SYS_exit, 0); return 0; }
static char *rd(const char *f) { int fd = open(f, O_RDONLY), n = fd < 0 ? -1 : read(fd, b, sizeof b - 1); if (n < 0) sprintf(b, "error %d", errno); else b[n] = 0; close(fd); return b; }
static char *at(int p, const char *f) { static char q[2][80]; static int i; sprintf(q[i ^= 1], "/proc/%d%s%s", p, *f ? "/" : "", f); return q[i]; }
static const char *num(const char *s) { static char o[8][40]; static int i; int v = atoi(s); i = (i + 1) % 8; if (v == k) return "first"; if (v == t) return "other"; if (v == getpid()) return "me"; return sprintf(o[i], "%d", v), o[i]; }
static void field(int p, const char *f, const char *key) { rd(at(p, f)); char *s = strstr(b, key); if (!s) { printf(" %s none", key); return; } s += strlen(key), s += strspn(s, " \t"); printf(" %s%s", key, num(s)); }
static int listed(const char *d, int p) { DIR *x = opendir(d); struct dirent *e; int r = 0; while (x && (e = readdir(x))) r |= atoi(e->d_name) == p; return x ? closedir(x), r : -1; }
static int count(const char *d) { DIR *x = opendir(d); struct dirent *e; int r = 0; while (x && (e = readdir(x))) r++; return x ? closedir(x), r : -errno; }
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    sh = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (!(k = fork())) { pthread_t x; prctl(PR_SET_NAME, "first"); pthread_create(&x, 0, thread, 0); for (;;) pause(); }
    while (!sh[1]) usleep(1000);
    usleep(20000), t = sh[1];
    puts("case: the directory");
    struct stat a, c;
    stat(at(t, ""), &a), stat(at(k, ""), &c);
    printf("  listed %d %d, stat %d, links %d %d, mode %o\n", listed("/proc", k), listed("/proc", t), E(access(at(t, ""), F_OK)), (int)a.st_nlink, (int)c.st_nlink, a.st_mode & 07777);
    printf("  another inode %d, as task's %d, entries as the first's %d, in task %d and %d\n", a.st_ino != c.st_ino, ({ char q[60]; struct stat s; sprintf(q, "task/%d", t), stat(at(k, q), &s), s.st_ino == a.st_ino; }), count(at(t, "")) == count(at(k, "")), listed(at(t, "task"), k), listed(at(t, "task"), t));
    puts("case: files");
    printf("  status:"), field(t, "status", "Tgid:"), field(t, "status", "Ngid:"), rd(at(t, "status")), printf(" Pid:%s", num(strstr(b, "\nPid:") + 5)), field(t, "status", "PPid:"), field(t, "status", "TracerPid:"), rd(at(t, "status")), printf(" Threads:%d\n", atoi(strstr(b, "Threads:") + 8));
    rd(at(t, "status")), b[strcspn(b, "\n")] = 0, printf("  %s", b), printf(", comm %s", rd(at(t, "comm")));
    char *f[2];
    for (int i = 0; i < 4; i++) {
        char q[60];
        if (i > 1) sprintf(q, "task/%d/stat", i & 1 ? t : k); else strcpy(q, "stat");
        rd(at(i < 2 ? i ? t : k : t, q));
        int pid = atoi(b), threads = 0; unsigned long ut = 0, s = 0; char *p = strrchr(b, ')');
        sscanf(p + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu %*d %*d %*d %*d %d", &ut, &s, &threads);
        printf("  %s: pid %s, name %.7s, threads %d, time %s\n", i > 1 ? i & 1 ? "stat of task/other" : "stat of task/first" : i ? "stat of the other" : "stat of the first", num(b), strchr(b, '('), threads, ut + s > 5 ? "some" : "none");
    }
    static const char *n[] = {"cmdline", "environ", "maps", "statm", "limits", "cgroup", "mountinfo", "io", "oom_score_adj", "loginuid", "wchan", "auxv", "smaps_rollup", "timerslack_ns", "coredump_filter", "autogroup", "schedstat", "syscall", "personality"};
    for (int i = 0; i < 19; i++) { char *x = strdup(rd(at(k, n[i]))), *y = rd(at(t, n[i])); printf("%s%s %s", i % 6 ? ", " : i ? "\n  " : "  ", n[i], strncmp(y, "error", 5) ? strcmp(x, y) ? "differs" : "same" : y); }
    char l[100] = "", m[100] = "";
    readlink(at(t, "exe"), l, 99), readlink(at(k, "exe"), m, 99), printf("\n  exe same %d, fd %d, ns %d, attr %d, map_files %d, net %d\n", !strcmp(l, m), count(at(t, "fd")) == count(at(k, "fd")), count(at(t, "ns")) == count(at(k, "ns")), access(at(t, "attr"), F_OK), access(at(t, "map_files"), F_OK), access(at(t, "net/dev"), F_OK));
    int fd = open(at(t, "comm"), O_WRONLY), r = E(write(fd, "new", 3));
    close(fd), printf("  comm written %d: %.4s", r, rd(at(t, "comm"))), printf("  the first's %s", rd(at(k, "comm")));
    puts("case: the thread ends");
    sh[2] = 1, usleep(50000);
    printf("  stat %d, the first %d\n", E(stat(at(t, ""), &a)), E(stat(at(k, ""), &a)));
    kill(k, SIGKILL), waitpid(k, 0, 0), puts("TEST PASS proctid");
}
