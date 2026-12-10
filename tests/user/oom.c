// The OOM killer: /proc/<pid>/oom_score_adj (range, floor, inheritance,
// legacy oom_adj), oom_score, a cgroup's memory.max (the biggest process
// killed, an oom_score_adj -1000 one spared, memory.events) and a global
// out-of-memory (the hog killed, the rest of the system untouched).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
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
static char buf[1 << 16];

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

static long field(const char *path, const char *key) {
    const char *s = get(path);
    size_t k = strlen(key);
    for (const char *p = s; (p = strstr(p, key)); p++)
        if ((p == s || p[-1] == '\n') && p[k] == ' ') return atol(p + k + 1);
    return -1;
}

static char comm[32];

static int klog_has(const char *needle) {
    static char log[1 << 18];
    int n = klogctl(3, log, sizeof log - 1);
    if (n < 0) return 0;
    log[n] = 0;
    if (strstr(log, needle)) return 1;
    for (char *l = strtok(log, "\n"); l; l = strtok(0, "\n"))
        if (strstr(l, "Killed process")) printf("klog: %s\n", l);
    return 0;
}

// Touch `mb` MiB of fresh anonymous memory.
static void touch(long mb) {
    char *p = mmap(0, mb << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) _exit(2);
    for (long i = 0; i < mb << 20; i += 4096) p[i] = 1;
}

static void join(const char *cg) {
    char s[16];
    snprintf(s, sizeof s, "%d", getpid());
    if (put(cg, s)) _exit(3);
}

static void adj_tests(void) {
    CHECK(num("/proc/self/oom_score_adj") == 0);
    CHECK(num("/proc/self/oom_adj") == 0);
    CHECK(put("/proc/self/oom_score_adj", "1001") == EINVAL);
    CHECK(put("/proc/self/oom_score_adj", "x") == EINVAL);
    CHECK(put("/proc/self/oom_score_adj", "500") == 0);
    CHECK(num("/proc/self/oom_adj") == 8);
    CHECK(put("/proc/self/oom_adj", "15") == 0);
    CHECK(num("/proc/self/oom_score_adj") == 1000);
    CHECK(put("/proc/self/oom_adj", "16") == EINVAL);
    CHECK(put("/proc/self/oom_adj", "-17") == 0);
    CHECK(num("/proc/self/oom_score_adj") == -1000);
    CHECK(num("/proc/self/oom_score") == 0);
    // Root lowers the floor with its write; set it back to 0 first.
    CHECK(put("/proc/self/oom_score_adj", "0") == 0);
    pid_t c = fork();
    if (c == 0) {
        // Stay dumpable so /proc/self stays ours, as on Linux.
        if (setuid(65534) || prctl(PR_SET_DUMPABLE, 1)) _exit(4);
        int ok = num("/proc/self/oom_score_adj") == 0 &&
                 put("/proc/self/oom_score_adj", "300") == 0 &&
                 put("/proc/self/oom_score_adj", "0") == 0 &&
                 put("/proc/self/oom_score_adj", "-1") == EACCES &&
                 num("/proc/self/oom_score_adj") == 0;
        _exit(ok ? 0 : 1);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    // Inherited across fork; a big process scores higher.
    CHECK(put("/proc/self/oom_score_adj", "300") == 0);
    int p[2];
    CHECK(pipe(p) == 0);
    c = fork();
    if (c == 0) {
        touch(64);
        write(p[1], num("/proc/self/oom_score_adj") == 300 ? "y" : "n", 1);
        pause();
        _exit(0);
    }
    char r = 0;
    CHECK(read(p[0], &r, 1) == 1 && r == 'y');
    CHECK(put("/proc/self/oom_score_adj", "0") == 0);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/oom_score", c);
    long big = num(path), mine = num("/proc/self/oom_score");
    CHECK(big > mine && big > 0 && big <= 2000);
    kill(c, SIGKILL);
    waitpid(c, &st, 0);
    close(p[0]);
    close(p[1]);
    printf("adj ok\n");
}

static void memcg_tests(void) {
    mkdir("/sys", 0755);
    CHECK(mount("sysfs", "/sys", "sysfs", 0, 0) == 0 || errno == EBUSY);
    CHECK(mount("cgroup2", CG, "cgroup2", 0, 0) == 0 || errno == EBUSY);
    CHECK(put(CG "/cgroup.subtree_control", "+memory") == 0);
    CHECK(mkdir(CG "/oomt", 0755) == 0);
    CHECK(put(CG "/oomt/memory.max", "32M") == 0);
    CHECK(field(CG "/oomt/memory.events", "oom_kill") == 0);
    int p[2];
    CHECK(pipe(p) == 0);
    // A protected process with some memory, then a hog.
    pid_t guard = fork();
    if (guard == 0) {
        join(CG "/oomt/cgroup.procs");
        if (put("/proc/self/oom_score_adj", "-1000")) _exit(5);
        touch(8);
        write(p[1], "g", 1);
        for (;;) pause();
    }
    char r = 0;
    CHECK(read(p[0], &r, 1) == 1 && r == 'g');
    pid_t hog = fork();
    if (hog == 0) {
        join(CG "/oomt/cgroup.procs");
        touch(128);
        _exit(0);
    }
    int st;
    CHECK(waitpid(hog, &st, 0) == hog && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    CHECK(waitpid(guard, &st, WNOHANG) == 0);
    CHECK(field(CG "/oomt/memory.events", "oom_kill") >= 1);
    CHECK(field(CG "/oomt/memory.events", "oom") >= 1);
    CHECK(num(CG "/oomt/memory.current") <= 32 << 20);
    char msg[96];
    snprintf(msg, sizeof msg, "Memory cgroup out of memory: Killed process %d (%s)", hog, comm);
    CHECK(klog_has(msg));
    kill(guard, SIGKILL);
    CHECK(waitpid(guard, &st, 0) == guard);
    CHECK(rmdir(CG "/oomt") == 0);
    close(p[0]);
    close(p[1]);
    printf("memcg ok\n");
}

// Pages the kernel populates count too: MAP_POPULATE, mlock, a read()
// into untouched memory; and a limited group is checked on its own
// allocations even while an unlimited process faults all the time.
// Shared anonymous and memfd pages count as well.
static void hog(int how) {
    long len = 128L << 20;
    int pop = how == 0 ? MAP_POPULATE : 0;
    char *p = mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | pop, -1, 0);
    if (p == MAP_FAILED) _exit(2);
    if (how == 1 && mlock(p, len)) _exit(3);
    if (how == 2) {
        int z = open("/dev/zero", O_RDONLY);
        for (long o = 0; o < len;) {
            long n = read(z, p + o, len - o);
            if (n <= 0) _exit(4);
            o += n;
        }
    }
    if (how == 3) touch(128);
    if (how >= 4) {
        // Shared anonymous memory, then a memfd (shmem), touched.
        char *q;
        if (how == 4) {
            q = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        } else {
            int fd = memfd_create("hog", 0);
            if (fd < 0 || ftruncate(fd, len)) _exit(5);
            q = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        }
        if (q == MAP_FAILED) _exit(6);
        for (long o = 0; o < len; o += 4096) q[o] = 1;
    }
    _exit(0);
}

static void populate_tests(void) {
    CHECK(mkdir(CG "/oomp", 0755) == 0);
    CHECK(put(CG "/oomp/memory.max", "32M") == 0);
    // An unlimited process faulting pages in constantly.
    pid_t busy = fork();
    if (busy == 0) {
        for (;;) {
            char *p = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            for (int i = 0; i < 1 << 20; i += 4096) p[i] = 1;
            munmap(p, 1 << 20);
        }
    }
    for (int how = 0; how < 6; how++) {
        long before = field(CG "/oomp/memory.events", "oom_kill");
        pid_t c = fork();
        if (c == 0) {
            join(CG "/oomp/cgroup.procs");
            hog(how);
        }
        int st = 0;
        waitpid(c, &st, 0);
        // A read() past the limit: Linux fails the copy (exit 4), Lynux
        // (checking in batches) kills; either way it does not get 128M.
        if (how == 2 && WIFEXITED(st) && WEXITSTATUS(st) == 4) continue;
        if (!WIFSIGNALED(st)) printf("hog %d: status %#x\n", how, st);
        CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
        CHECK(field(CG "/oomp/memory.events", "oom_kill") > before);
    }
    kill(busy, SIGKILL);
    waitpid(busy, 0, 0);
    CHECK(rmdir(CG "/oomp") == 0);
    printf("populate ok\n");
}

static void global_tests(void) {
    long before = field("/proc/vmstat", "oom_kill");
    pid_t hog = fork();
    if (hog == 0) {
        if (put("/proc/self/oom_score_adj", "1000")) _exit(5);
        for (;;) touch(64);
    }
    int st;
    CHECK(waitpid(hog, &st, 0) == hog && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    CHECK(field("/proc/vmstat", "oom_kill") > before);
    char msg[96];
    snprintf(msg, sizeof msg, "Out of memory: Killed process %d (%s)", hog, comm);
    CHECK(klog_has(msg));
    // The system still works.
    pid_t c = fork();
    if (c == 0) {
        touch(16);
        _exit(0);
    }
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("global ok\n");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(120);
    snprintf(comm, sizeof comm, "%s", get("/proc/self/comm"));
    comm[strcspn(comm, "\n")] = 0;
    adj_tests();
    memcg_tests();
    populate_tests();
    global_tests();
    if (fails) return 1;
    printf("TEST PASS oom\n");
    return 0;
}
