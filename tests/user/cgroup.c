// cgroup v2: the cgroup2 filesystem, membership (cgroup.procs,
// /proc/<pid>/cgroup, inheritance), controllers (subtree_control, the "no
// internal processes" rule), pids.max enforcement, limits and stats.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                         \
    do {                                                                                 \
        if (!(c)) {                                                                      \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);        \
            fails++;                                                                     \
        }                                                                                \
    } while (0)

#define CG "/sys/fs/cgroup"
static char buf[4096];

static const char *get(const char *path) {
    buf[0] = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return "";
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    return buf;
}

// Write `s`; 0 or the errno.
static int put(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    int r = write(fd, s, strlen(s)) == (ssize_t)strlen(s) ? 0 : errno;
    close(fd);
    return r;
}

static long num(const char *path) { return atol(get(path)); }

// cpu.stat usage_usec of cgroup directory `dir`.
static long usage(const char *dir) {
    char p[128];
    snprintf(p, sizeof p, "%s/cpu.stat", dir);
    const char *s = strstr(get(p), "usage_usec ");
    return s ? atol(s + 11) : -1;
}

// Spin for `ms` milliseconds of wall time.
static void burn(int ms) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    do clock_gettime(CLOCK_MONOTONIC, &b);
    while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}

static int has_word(const char *s, const char *w) {
    size_t n = strlen(w);
    for (const char *p = s; (p = strstr(p, w)); p += n)
        if ((p == s || p[-1] == ' ' || p[-1] == '\n') && (p[n] == ' ' || p[n] == '\n' || !p[n]))
            return 1;
    return 0;
}

// A child that waits for a byte on `fd`, then exits.
static pid_t idler(int fd) {
    pid_t c = fork();
    if (c == 0) {
        char x;
        read(fd, &x, 1);
        _exit(0);
    }
    return c;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(60);
    mkdir("/sys", 0755);
    CHECK(mount("sysfs", "/sys", "sysfs", 0, 0) == 0 || errno == EBUSY);
    CHECK(mount("cgroup2", CG, "cgroup2", 0, 0) == 0);
    struct statfs sf;
    CHECK(statfs(CG, &sf) == 0 && sf.f_type == 0x63677270);
    CHECK(strcmp(get("/proc/self/cgroup"), "0::/\n") == 0);
    const char *ctl = get(CG "/cgroup.controllers");
    CHECK(has_word(ctl, "cpu") && has_word(ctl, "memory") && has_word(ctl, "pids"));
    CHECK(strstr(get("/proc/cgroups"), "pids\t") != 0);
    CHECK(strstr(get("/proc/filesystems"), "cgroup2") != 0);
    CHECK(put(CG "/cgroup.subtree_control", "+cpu +memory +pids") == 0);
    CHECK(put(CG "/cgroup.subtree_control", "+nosuch") == EINVAL);

    // A cgroup and its interface files.
    CHECK(mkdir(CG "/t", 0755) == 0);
    CHECK(mkdir(CG "/t", 0755) == -1 && errno == EEXIST);
    struct stat st;
    CHECK(stat(CG "/t/pids.max", &st) == 0 && stat(CG "/t/memory.max", &st) == 0 &&
          stat(CG "/t/cpu.weight", &st) == 0 && stat(CG "/t/cgroup.procs", &st) == 0);
    CHECK(stat(CG "/pids.max", &st) == -1); // not at the root
    CHECK(strcmp(get(CG "/t/cgroup.procs"), "") == 0);
    CHECK(strstr(get(CG "/t/cgroup.events"), "populated 0") != 0);
    CHECK(strcmp(get(CG "/t/cgroup.type"), "domain\n") == 0);
    CHECK(strcmp(get(CG "/t/pids.max"), "max\n") == 0);
    CHECK(has_word(get(CG "/t/cgroup.controllers"), "pids"));
    CHECK(creat(CG "/t/file", 0644) == -1);

    // Membership: moved by pid, inherited by children.
    int p[2];
    CHECK(pipe(p) == 0);
    pid_t c = idler(p[0]);
    // Wait until the idler sleeps in read(), its pages faulted in here.
    char sp[64];
    snprintf(sp, sizeof sp, "/proc/%d/stat", c);
    for (int i = 0; i < 1000 && !strstr(get(sp), ") S "); i++) usleep(1000);
    char s[32];
    snprintf(s, sizeof s, "%d", c);
    CHECK(put(CG "/t/cgroup.procs", s) == 0);
    snprintf(s, sizeof s, "%d\n", c);
    CHECK(strcmp(get(CG "/t/cgroup.procs"), s) == 0);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/cgroup", c);
    CHECK(strcmp(get(path), "0::/t\n") == 0);
    CHECK(strstr(get(CG "/t/cgroup.events"), "populated 1") != 0);
    CHECK(num(CG "/t/pids.current") == 1);
    // Pages stay charged where they were allocated: moving a process
    // moves none; what it allocates after the move counts here.
    CHECK(num(CG "/t/memory.current") == 0);
    int hq[2];
    CHECK(pipe(hq) == 0);
    pid_t hog = fork();
    if (hog == 0) {
        if (put(CG "/t/cgroup.procs", "0")) _exit(1);
        static char mem[1 << 20];
        volatile char *m = mem;
        for (int i = 0; i < (int)sizeof mem; i += 4096) m[i] = 1;
        write(hq[1], "x", 1);
        pause();
        _exit(0);
    }
    char hx;
    CHECK(read(hq[0], &hx, 1) == 1);
    long used = num(CG "/t/memory.current");
    CHECK(used >= 15 << 16); // the 1 MiB, less a page touched before the move
    CHECK(strstr(get(CG "/t/memory.stat"), "anon ") != 0);
    kill(hog, SIGKILL);
    CHECK(waitpid(hog, 0, 0) == hog);
    CHECK(num(CG "/t/memory.current") <= used / 4); // freed at exit
    close(hq[0]);
    close(hq[1]);
    CHECK(strstr(get(CG "/t/cpu.stat"), "usage_usec ") != 0);
    CHECK(mkdir(CG "/t/a", 0755) == 0);
    // t has a process: no domain controller for its children (pids and cpu
    // are threaded, so allowed).
    CHECK(put(CG "/t/cgroup.subtree_control", "+memory") == EBUSY);
    CHECK(put(CG "/t/cgroup.subtree_control", "+pids") == 0);
    CHECK(put(CG "/t/cgroup.subtree_control", "-pids") == 0);
    CHECK(rmdir(CG "/t") == -1 && errno == EBUSY);
    CHECK(write(p[1], "x", 1) == 1);
    int ws;
    CHECK(waitpid(c, &ws, 0) == c);
    CHECK(strstr(get(CG "/t/cgroup.events"), "populated 0") != 0);
    CHECK(num(CG "/t/pids.current") == 0);
    // Controllers for t's children; then t takes no processes itself.
    CHECK(put(CG "/t/cgroup.subtree_control", "+memory") == 0);
    CHECK(strcmp(get(CG "/t/a/cgroup.controllers"), "memory\n") == 0);
    CHECK(stat(CG "/t/a/memory.max", &st) == 0 && stat(CG "/t/a/pids.max", &st) == -1);
    CHECK(put(CG "/t/cgroup.procs", "0") == EBUSY);
    CHECK(put(CG "/t/cgroup.subtree_control", "-memory") == 0);
    CHECK(rmdir(CG "/t/a") == 0);
    puts("membership ok");

    // pids.max: forks past it fail with EAGAIN, counted in pids.events.
    CHECK(put(CG "/t/pids.max", "3") == 0 && strcmp(get(CG "/t/pids.max"), "3\n") == 0);
    CHECK(put(CG "/t/pids.max", "lots") == EINVAL);
    int q[2], r[2];
    CHECK(pipe(q) == 0 && pipe(r) == 0);
    c = fork();
    if (c == 0) {
        // Join t, then fork until refused: 2 children fit beside us.
        if (put(CG "/t/cgroup.procs", "0") != 0) _exit(10);
        int made = 0, err = 0;
        for (int i = 0; i < 5; i++) {
            pid_t k = fork();
            if (k == 0) {
                char x;
                read(q[0], &x, 1);
                _exit(0);
            }
            if (k < 0) {
                err = errno;
                break;
            }
            made++;
        }
        char res[2] = {(char)made, (char)err};
        write(r[1], res, 2);
        char x;
        read(q[0], &x, 1);
        while (wait(0) > 0) {
        }
        _exit(0);
    }
    char res[2];
    CHECK(read(r[0], res, 2) == 2);
    CHECK(res[0] == 2 && res[1] == EAGAIN);
    CHECK(num(CG "/t/pids.current") == 3);
    CHECK(strcmp(get(CG "/t/pids.events"), "max 1\n") == 0 || strstr(buf, "max 1\n"));
    CHECK(write(q[1], "xxxx", 4) == 4);
    CHECK(waitpid(c, &ws, 0) == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    CHECK(put(CG "/t/pids.max", "max") == 0);
    puts("pids ok");

    // Limits are parsed and kept.
    CHECK(put(CG "/t/memory.max", "1M") == 0 && strcmp(get(CG "/t/memory.max"), "1048576\n") == 0);
    CHECK(put(CG "/t/memory.max", "100000") == 0 && num(CG "/t/memory.max") == 98304);
    CHECK(put(CG "/t/memory.max", "max") == 0 && strcmp(get(CG "/t/memory.max"), "max\n") == 0);
    CHECK(put(CG "/t/cpu.max", "50000 100000") == 0 &&
          strcmp(get(CG "/t/cpu.max"), "50000 100000\n") == 0);
    CHECK(put(CG "/t/cpu.max", "max") == 0 && strcmp(get(CG "/t/cpu.max"), "max 100000\n") == 0);
    CHECK(put(CG "/t/cpu.weight", "0") == ERANGE);
    CHECK(put(CG "/t/cpu.weight", "200") == 0 && num(CG "/t/cpu.weight") == 200);
    // cgroup.max.descendants limits mkdir.
    CHECK(put(CG "/t/cgroup.max.descendants", "1") == 0);
    CHECK(mkdir(CG "/t/x", 0755) == 0);
    CHECK(mkdir(CG "/t/y", 0755) == -1 && errno == EAGAIN);
    CHECK(strstr(get(CG "/t/cgroup.stat"), "nr_descendants 1") != 0);
    CHECK(rmdir(CG "/t/x") == 0 && rmdir(CG "/t") == 0);
    CHECK(stat(CG "/t", &st) == -1 && errno == ENOENT);
    puts("limits ok");

    // cpu.stat accumulates where the time was used: kept after a move and
    // after exit; a parent keeps its removed children's time.
    CHECK(mkdir(CG "/p", 0755) == 0 && mkdir(CG "/p/a", 0755) == 0 && mkdir(CG "/p/b", 0755) == 0);
    int go[2], done[2];
    CHECK(pipe(go) == 0 && pipe(done) == 0);
    c = fork();
    if (c == 0) {
        char x;
        if (put(CG "/p/a/cgroup.procs", "0")) _exit(1);
        burn(300);
        write(done[1], "a", 1);
        read(go[0], &x, 1);
        if (put(CG "/p/b/cgroup.procs", "0")) _exit(2);
        burn(300);
        _exit(0);
    }
    char x;
    CHECK(read(done[0], &x, 1) == 1);
    long a1 = usage(CG "/p/a"), b1 = usage(CG "/p/b");
    CHECK(a1 >= 200000 && b1 == 0);
    CHECK(write(go[1], "g", 1) == 1);
    CHECK(waitpid(c, &ws, 0) == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    long a2 = usage(CG "/p/a"), b2 = usage(CG "/p/b"), p2 = usage(CG "/p");
    CHECK(a2 >= a1 && a2 < a1 + 100000);
    CHECK(b2 >= 200000 && b2 < 450000);
    CHECK(p2 >= a2 + b2 - 20000);
    CHECK(rmdir(CG "/p/a") == 0 && rmdir(CG "/p/b") == 0);
    CHECK(usage(CG "/p") >= p2);
    CHECK(rmdir(CG "/p") == 0);
    puts("cpu ok");

    if (fails == 0) puts("TEST PASS cgroup");
    return fails != 0;
}
