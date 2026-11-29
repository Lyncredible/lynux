// Namespaces (UTS, mount, IPC; unshare/clone/setns, /proc/<pid>/ns) and
// scheduling attributes (policies, ioprio, nice permissions). As root it
// covers everything; unprivileged (a Linux host) only the permission rules.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)
#define DENIED(c, e) CHECK((c) == -1 && errno == (e))

#define IOPRIO(c, l) ((c) << 13 | (l))
static int ioprio_set(int which, int who, int v) { return syscall(SYS_ioprio_set, which, who, v); }
static int ioprio_get(int which, int who) { return syscall(SYS_ioprio_get, which, who); }

static unsigned long long ns_ino(pid_t pid, const char *kind) {
    char p[64], l[64];
    snprintf(p, sizeof p, "/proc/%d/ns/%s", pid, kind);
    ssize_t n = readlink(p, l, sizeof l - 1);
    if (n < 0) return 0;
    l[n] = 0;
    char want[16];
    snprintf(want, sizeof want, "%s:[", kind);
    if (strncmp(l, want, strlen(want))) return 0;
    unsigned long long ino = strtoull(l + strlen(want), NULL, 10);
    struct stat s;
    // stat of the link target is the namespace inode itself.
    if (stat(p, &s) || s.st_ino != ino) return 0;
    return ino;
}

static int wait_ok(pid_t k) {
    int ws;
    if (waitpid(k, &ws, 0) != k || !WIFEXITED(ws)) return -1;
    return WEXITSTATUS(ws);
}

static void common(void) {
    // /proc/<pid>/ns: readlink "kind:[ino]" matching stat.
    const char *kinds[] = {"cgroup", "ipc", "mnt", "net", "pid", "user", "uts"};
    for (unsigned i = 0; i < sizeof kinds / sizeof *kinds; i++) CHECK(ns_ino(getpid(), kinds[i]) != 0);
    int fd = open("/proc/self/ns/uts", O_RDONLY);
    CHECK(fd >= 0);
    DENIED(setns(fd, CLONE_NEWNS), EINVAL); // wrong type
    close(fd);
    DENIED(unshare(0x1), EINVAL);           // not an unshare flag
    CHECK(unshare(CLONE_FILES | CLONE_FS) == 0);
    CHECK(ioprio_set(1, 0, IOPRIO(2, 3)) == 0 && ioprio_get(1, 0) == IOPRIO(2, 3));
    CHECK(ioprio_set(1, 0, IOPRIO(3, 0)) == 0 && ioprio_get(1, 0) == IOPRIO(3, 0));
    CHECK(ioprio_set(1, 0, IOPRIO(2, 8)) == 0); // bits above the level are hints
    DENIED(ioprio_set(1, 0, IOPRIO(0, 1)), EINVAL);
    DENIED(ioprio_set(1, 0, IOPRIO(5, 0)), EINVAL);
    DENIED(ioprio_set(9, 0, IOPRIO(2, 0)), EINVAL);
    CHECK(ioprio_set(1, 0, 0) == 0 && ioprio_get(1, 0) == 0);
    struct sched_param sp = {0};
    CHECK(sched_getscheduler(0) == SCHED_OTHER);
    CHECK(sched_setscheduler(0, SCHED_BATCH, &sp) == 0 && sched_getscheduler(0) == SCHED_BATCH);
    CHECK(sched_setscheduler(0, SCHED_OTHER, &sp) == 0);
    sp.sched_priority = 5;
    DENIED(sched_setscheduler(0, SCHED_OTHER, &sp), EINVAL);
    sp.sched_priority = 100;
    DENIED(sched_setscheduler(0, SCHED_FIFO, &sp), EINVAL);
    DENIED(sched_setscheduler(-1, SCHED_OTHER, &sp), EINVAL);
    CHECK(sched_get_priority_max(SCHED_FIFO) == 99 && sched_get_priority_min(SCHED_RR) == 1);
    // sched_setattr / sched_getattr.
    struct { unsigned size, policy; unsigned long long flags; int nice; unsigned prio;
             unsigned long long rt, dl, per; unsigned umin, umax; } at;
    memset(&at, 0, sizeof at);
    at.policy = SCHED_BATCH;
    at.nice = 6;
    CHECK(syscall(SYS_sched_setattr, 0, &at, 0) == 0);
    memset(&at, 0xff, sizeof at);
    CHECK(syscall(SYS_sched_getattr, 0, &at, sizeof at, 0) == 0);
    CHECK(at.size == 56 && at.policy == SCHED_BATCH && at.flags == 0 && at.nice == 6 && at.prio == 0);
    CHECK(getpriority(PRIO_PROCESS, 0) == 6);
    DENIED(syscall(SYS_sched_getattr, 0, &at, 40, 0), EINVAL);
    memset(&at, 0, sizeof at);
    at.size = 48;
    at.flags = 1; // RESET_ON_FORK
    CHECK(syscall(SYS_sched_setattr, 0, &at, 0) == -1 ? errno == EPERM : 1); // nice 0 < 6
    at.nice = 7;
    CHECK(syscall(SYS_sched_setattr, 0, &at, 0) == 0);
    CHECK(sched_getscheduler(0) == (SCHED_OTHER | SCHED_RESET_ON_FORK));
}

// Unprivileged: creating/joining namespaces and raising priorities fail.
static void unprivileged(void) {
    DENIED(unshare(CLONE_NEWUTS), EPERM);
    DENIED(unshare(CLONE_NEWNS), EPERM);
    DENIED(sethostname("x", 1), EPERM);
    int fd = open("/proc/self/ns/uts", O_RDONLY);
    DENIED(setns(fd, CLONE_NEWUTS), EPERM);
    close(fd);
    struct sched_param sp = {10};
    DENIED(sched_setscheduler(0, SCHED_FIFO, &sp), EPERM);
    DENIED(ioprio_set(1, 0, IOPRIO(1, 0)), EPERM);
    CHECK(setpriority(PRIO_PROCESS, 0, 9) == 0);
    DENIED(setpriority(PRIO_PROCESS, 0, 8), EACCES); // lowering nice
    DENIED(setpriority(PRIO_PROCESS, 1, 10), EPERM); // init belongs to root
    DENIED(mount("none", "/tmp", "tmpfs", 0, NULL), EPERM);
    pid_t k = fork();
    if (k == 0) {
        // Leaving SCHED_IDLE needs CAP_SYS_NICE.
        struct sched_param z = {0};
        if (sched_setscheduler(0, SCHED_IDLE, &z)) _exit(1);
        if (sched_setscheduler(0, SCHED_OTHER, &z) != -1 || errno != EPERM) _exit(2);
        _exit(0);
    }
    CHECK(wait_ok(k) == 0);
}

static atomic_int thread_tid, thread_stop;
static void *idle_thread(void *a) {
    (void)a;
    atomic_store(&thread_tid, gettid());
    while (!atomic_load(&thread_stop)) sched_yield();
    return NULL;
}

static void root_tests(void) {
    char host[65];
    struct utsname u;
    CHECK(uname(&u) == 0);
    strcpy(host, u.nodename);
    // UTS: unshare, sethostname; the parent is unaffected.
    pid_t k = fork();
    if (k == 0) {
        unsigned long long before = ns_ino(getpid(), "uts");
        if (unshare(CLONE_NEWUTS)) _exit(2);
        if (ns_ino(getpid(), "uts") == before || ns_ino(getpid(), "uts") == 0) _exit(3);
        if (sethostname("inner", 5) || setdomainname("dom", 3)) _exit(4);
        if (uname(&u) || strcmp(u.nodename, "inner") || strcmp(u.domainname, "dom")) _exit(5);
        char b[64] = {0};
        int fd = open("/proc/sys/kernel/hostname", O_RDONLY);
        if (fd < 0 || read(fd, b, sizeof b) <= 0 || strcmp(b, "inner\n")) _exit(6);
        char big[66];
        memset(big, 'x', sizeof big);
        DENIED(sethostname(big, 65), EINVAL);
        // 64 non-UTF-8 bytes fill nodename exactly, leaving other fields.
        memset(big, 0xff, 64);
        if (sethostname(big, 64) || uname(&u)) _exit(8);
        if (memcmp(u.nodename, big, 64) || u.nodename[64] || strcmp(u.release, "") == 0) _exit(9);
        if (strcmp(u.sysname, "Linux") || strcmp(u.domainname, "dom")) _exit(10);
        _exit(fails ? 7 : 0);
    }
    CHECK(wait_ok(k) == 0);
    CHECK(uname(&u) == 0 && strcmp(u.nodename, host) == 0);
    // clone(CLONE_NEWUTS) gives the child its own namespace.
    k = syscall(SYS_clone, CLONE_NEWUTS | SIGCHLD, 0, 0, 0, 0);
    if (k == 0) {
        sethostname("cloned", 6);
        _exit(uname(&u) == 0 && strcmp(u.nodename, "cloned") == 0 ? 0 : 1);
    }
    CHECK(k > 0 && wait_ok(k) == 0);
    CHECK(uname(&u) == 0 && strcmp(u.nodename, host) == 0);
    DENIED(syscall(SYS_clone, CLONE_NEWNS | CLONE_FS | SIGCHLD, 0, 0, 0, 0), EINVAL);

    // Mount namespace: mounts are private to it.
    mkdir("/tmp/nsm", 0755);
    int ready[2], go[2];
    CHECK(pipe(ready) == 0 && pipe(go) == 0);
    pid_t a = fork();
    if (a == 0) {
        if (unshare(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC)) _exit(2);
        if (mount("none", "/tmp/nsm", "tmpfs", 0, NULL)) _exit(3);
        int fd = open("/tmp/nsm/inside", O_CREAT | O_WRONLY, 0644);
        if (fd < 0) _exit(4);
        close(fd);
        sethostname("ns-a", 4);
        FILE *m = fopen("/proc/self/mounts", "r");
        char line[256];
        int seen = 0;
        while (m && fgets(line, sizeof line, m)) seen |= strstr(line, " /tmp/nsm ") != NULL;
        if (m) fclose(m);
        if (!seen) _exit(5);
        char c = 'r';
        write(ready[1], &c, 1);
        read(go[0], &c, 1);
        if (umount("/tmp/nsm")) _exit(6);
        _exit(access("/tmp/nsm/inside", F_OK) == 0 ? 7 : 0);
    }
    char c;
    CHECK(read(ready[0], &c, 1) == 1);
    CHECK(access("/tmp/nsm/inside", F_OK) == -1); // not visible outside
    char mp[64];
    snprintf(mp, sizeof mp, "/proc/%d/mounts", a);
    FILE *m = fopen(mp, "r");
    char line[256];
    int seen = 0;
    while (m && fgets(line, sizeof line, m)) seen |= strstr(line, " /tmp/nsm ") != NULL;
    if (m) fclose(m);
    CHECK(seen); // /proc/<pid>/mounts shows that process's namespace
    m = fopen("/proc/self/mounts", "r");
    seen = 0;
    while (m && fgets(line, sizeof line, m)) seen |= strstr(line, " /tmp/nsm ") != NULL;
    if (m) fclose(m);
    CHECK(!seen);
    CHECK(ns_ino(a, "mnt") != ns_ino(getpid(), "mnt") && ns_ino(a, "ipc") != ns_ino(getpid(), "ipc"));
    // setns via namespace files and via a pidfd.
    k = fork();
    if (k == 0) {
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/ns/mnt", a);
        int fd = open(p, O_RDONLY);
        if (fd < 0 || setns(fd, CLONE_NEWNS)) _exit(2);
        if (access("/tmp/nsm/inside", F_OK)) _exit(3);
        if (ns_ino(getpid(), "mnt") != ns_ino(a, "mnt")) _exit(4);
        int pf = syscall(SYS_pidfd_open, a, 0);
        if (pf < 0 || setns(pf, CLONE_NEWUTS)) _exit(5);
        if (uname(&u) || strcmp(u.nodename, "ns-a")) _exit(6);
        DENIED(setns(pf, 0), EINVAL);
        _exit(fails ? 7 : 0);
    }
    CHECK(wait_ok(k) == 0);
    // A process sharing its fs context (CLONE_FS) can't join a mount
    // namespace: that would move a peer's root and cwd.
    {
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/ns/mnt", a);
        int fd = open(p, O_RDONLY);
        CHECK(fd >= 0);
        k = syscall(SYS_clone, CLONE_FS | SIGCHLD, 0, 0, 0, 0);
        if (k == 0) _exit(setns(fd, CLONE_NEWNS) == -1 && errno == EINVAL ? 0 : 1);
        CHECK(k > 0 && wait_ok(k) == 0);
        close(fd);
    }
    CHECK(write(go[1], "g", 1) == 1);
    CHECK(wait_ok(a) == 0);
    rmdir("/tmp/nsm");

    // Scheduling policies.
    struct sched_param sp = {10};
    CHECK(sched_setscheduler(0, SCHED_FIFO | SCHED_RESET_ON_FORK, &sp) == 0);
    CHECK(sched_getscheduler(0) == (SCHED_FIFO | SCHED_RESET_ON_FORK));
    CHECK(sched_getparam(0, &sp) == 0 && sp.sched_priority == 10);
    k = fork();
    if (k == 0) _exit(sched_getscheduler(0) == SCHED_OTHER ? 0 : 1); // reset on fork
    CHECK(wait_ok(k) == 0);
    sp.sched_priority = 20;
    CHECK(sched_setscheduler(0, SCHED_RR, &sp) == 0);
    k = fork();
    if (k == 0) {
        struct sched_param q;
        if (sched_getscheduler(0) != SCHED_RR || sched_getparam(0, &q) || q.sched_priority != 20) _exit(1);
        if (setuid(1000)) _exit(2);
        q.sched_priority = 30;
        if (sched_setscheduler(0, SCHED_RR, &q) != -1 || errno != EPERM) _exit(3); // can't raise
        q.sched_priority = 5;
        if (sched_setscheduler(0, SCHED_RR, &q)) _exit(4); // may lower
        q.sched_priority = 0;
        if (sched_setscheduler(0, SCHED_OTHER, &q)) _exit(5);
        q.sched_priority = 1;
        if (sched_setscheduler(0, SCHED_FIFO, &q) != -1 || errno != EPERM) _exit(6);
        if (sched_setscheduler(getppid(), SCHED_OTHER, &(struct sched_param){0}) != -1 || errno != EPERM) _exit(7);
        if (ioprio_set(1, getppid(), IOPRIO(2, 0)) != -1 || errno != EPERM) _exit(8);
        // A refused sched_setattr (nice can't go down) changes nothing.
        struct { unsigned size, policy; unsigned long long flags; int nice; unsigned prio;
                 unsigned long long rt, dl, per; } at = {48, SCHED_BATCH, 0, 8, 0, 0, 0, 0};
        if (setpriority(PRIO_PROCESS, 0, 9)) _exit(11);
        if (syscall(SYS_sched_setattr, 0, &at, 0) != -1 || errno != EPERM) _exit(12);
        if (sched_getscheduler(0) != SCHED_OTHER || getpriority(PRIO_PROCESS, 0) != 9) _exit(13);
        q.sched_priority = 0;
        if (sched_setscheduler(0, SCHED_IDLE, &q)) _exit(9);
        if (sched_setscheduler(0, SCHED_OTHER, &q) != -1 || errno != EPERM) _exit(10);
        _exit(0);
    }
    int st = wait_ok(k);
    if (st) printf("sched child %d\n", st);
    CHECK(st == 0);
    sp.sched_priority = 0;
    CHECK(sched_setscheduler(0, SCHED_OTHER, &sp) == 0);
    // Policies are per thread.
    pthread_t th;
    CHECK(pthread_create(&th, NULL, idle_thread, NULL) == 0);
    while (!atomic_load(&thread_tid)) sched_yield();
    sp.sched_priority = 7;
    CHECK(sched_setscheduler(atomic_load(&thread_tid), SCHED_FIFO, &sp) == 0);
    CHECK(sched_getscheduler(atomic_load(&thread_tid)) == SCHED_FIFO && sched_getscheduler(0) == SCHED_OTHER);
    atomic_store(&thread_stop, 1);
    CHECK(pthread_join(th, NULL) == 0);
    CHECK(ioprio_set(1, 0, IOPRIO(1, 2)) == 0 && ioprio_get(1, 0) == IOPRIO(1, 2));
    k = fork();
    if (k == 0) _exit(ioprio_get(1, 0) == IOPRIO(1, 2) ? 0 : 1); // inherited
    CHECK(wait_ok(k) == 0);
    CHECK(ioprio_set(1, 0, 0) == 0);
    CHECK(setpriority(PRIO_PROCESS, 0, -5) == 0 && getpriority(PRIO_PROCESS, 0) == -5);
    CHECK(setpriority(PRIO_PROCESS, 0, 0) == 0);
}

int main(void) {
    common();
    if (geteuid() == 0)
        root_tests();
    else
        unprivileged();
    if (fails == 0) printf("TEST PASS ns%s\n", geteuid() ? " (unprivileged subset)" : "");
    return fails != 0;
}
