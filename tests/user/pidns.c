// PID namespaces: unshare/clone/setns with CLONE_NEWPID, numbering from 1,
// the namespace init (signal protection, orphan reaping, killing the
// namespace when it exits), wait/siginfo/status ids, nesting. Runs as root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)
// In a child: report failure through the exit status.
#define EXPECT(c)                                                                    \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            _exit(1);                                                                \
        }                                                                            \
    } while (0)

static int reap(pid_t p) {
    int st;
    if (waitpid(p, &st, 0) != p) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void msleep(int ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, 0);
}

static int same_ns(const char *a, const char *b) {
    struct stat x, y;
    return stat(a, &x) == 0 && stat(b, &y) == 0 && x.st_ino == y.st_ino;
}

// The value of a /proc/<pid>/status field.
static int status_field(pid_t p, const char *key, char *out, size_t n) {
    char path[64], buf[4096];
    snprintf(path, sizeof path, "/proc/%d/status", p);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (r <= 0) return -1;
    buf[r] = 0;
    char *s = strstr(buf, key);
    if (!s) return -1;
    s += strlen(key);
    while (*s == ':' || *s == '\t') s++;
    size_t i = 0;
    while (s[i] && s[i] != '\n' && i + 1 < n) out[i] = s[i], i++;
    out[i] = 0;
    return 0;
}

// unshare(CLONE_NEWPID) moves only the caller's future children.
static void t_unshare(void) {
    pid_t me = getpid();
    CHECK(unshare(CLONE_NEWPID) == 0);
    CHECK(getpid() == me);
    CHECK(same_ns("/proc/self/ns/pid", "/proc/1/ns/pid"));
    CHECK(!same_ns("/proc/self/ns/pid", "/proc/self/ns/pid_for_children"));
    // Again before a child exists there: EINVAL (Linux: active != for_children).
    CHECK(unshare(CLONE_NEWPID) == -1 && errno == EINVAL);

    int pfd[2];
    CHECK(pipe(pfd) == 0);
    pid_t c = fork();
    if (c == 0) {
        close(pfd[0]);
        EXPECT(getpid() == 1);
        EXPECT(getppid() == 0); // the parent is outside
        EXPECT(syscall(SYS_gettid) == 1);
        EXPECT(getpgid(0) == 0 && getsid(0) == 0); // outside too
        EXPECT(setsid() == 1 && getsid(0) == 1 && getpgrp() == 1);
        // A child is 2, sees 1 as its parent; wait and siginfo use our numbers.
        pid_t g = fork();
        if (g == 0) {
            if (getpid() != 2 || getppid() != 1) _exit(1);
            // Signals the init has no handler for are dropped, even SIGKILL.
            kill(1, SIGTERM);
            kill(1, SIGKILL);
            _exit(7);
        }
        EXPECT(g == 2);
        siginfo_t si;
        memset(&si, 0, sizeof si);
        EXPECT(waitid(P_PID, 2, &si, WEXITED) == 0 && si.si_pid == 2 && si.si_status == 7);
        // Orphans are adopted by this init.
        int q[2];
        EXPECT(pipe(q) == 0);
        pid_t a = fork();
        if (a == 0) {
            if (fork() == 0) {
                close(q[0]);
                for (int i = 0; i < 200 && getppid() != 1; i++) msleep(10);
                char r = getppid() == 1 ? 'y' : 'n';
                write(q[1], &r, 1);
                _exit(0);
            }
            _exit(0);
        }
        close(q[1]);
        EXPECT(reap(a) == 0);
        char r = 0;
        EXPECT(read(q[0], &r, 1) == 1 && r == 'y');
        EXPECT(wait(0) == 4); // the adopted grandchild
        // Out-of-namespace pids don't exist here.
        // (As pid 1, the outer process's number names this init here.)
        EXPECT(me == 1 || (kill(me, 0) == -1 && errno == ESRCH));
        EXPECT(waitpid(me, 0, WNOHANG) == -1 && errno == ECHILD);
        write(pfd[1], "k", 1);
        pause(); // the parent kills us from outside
        _exit(2);
    }
    close(pfd[1]);
    char k;
    CHECK(read(pfd[0], &k, 1) == 1);
    close(pfd[0]);
    // The parent sees the child's global pid, and NSpid lists both.
    char v[64], want[64];
    snprintf(want, sizeof want, "%d\t1", c);
    CHECK(status_field(c, "NSpid", v, sizeof v) == 0 && strcmp(v, want) == 0);
    CHECK(kill(c, SIGKILL) == 0);
    CHECK(reap(c) == 128 + SIGKILL);
}

// When the init exits, the rest of the namespace is killed and no new
// process can enter it.
static void t_init_exit(void) {
    pid_t h = fork();
    if (h == 0) {
        EXPECT(unshare(CLONE_NEWPID) == 0);
        int live[2], ready[2];
        EXPECT(pipe(live) == 0 && pipe(ready) == 0);
        pid_t i = fork();
        if (i == 0) {
            if (fork() == 0) {
                // Holds `live` open until killed.
                write(ready[1], "r", 1);
                for (;;) pause();
            }
            char c;
            close(ready[1]);
            _exit(read(ready[0], &c, 1) == 1 ? 3 : 1);
        }
        close(live[1]);
        close(ready[1]);
        char c;
        EXPECT(reap(i) == 3);
        // EOF once the sleeper died.
        EXPECT(read(live[0], &c, 1) == 0);
        EXPECT(fork() == -1 && errno == ENOMEM);
        _exit(0);
    }
    CHECK(reap(h) == 0);
}

// setns to a PID namespace: children go there, numbered in it.
static void t_setns(void) {
    int go[2];
    CHECK(pipe(go) == 0);
    pid_t h = fork();
    if (h == 0) {
        EXPECT(unshare(CLONE_NEWPID) == 0);
        pid_t i = fork();
        if (i == 0) {
            char c;
            close(go[1]);
            read(go[0], &c, 1); // the namespace's init stays until told
            _exit(0);
        }
        close(go[0]);
        close(go[1]);
        _exit(reap(i));
    }
    // Find h's child: wait until its ns differs from ours.
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/pid_for_children", h);
    int fd = -1;
    for (int n = 0; n < 200 && fd < 0; n++) {
        if (!same_ns(path, "/proc/self/ns/pid")) fd = open(path, O_RDONLY);
        else msleep(10);
    }
    CHECK(fd >= 0);
    pid_t c = fork();
    if (c == 0) {
        EXPECT(setns(fd, CLONE_NEWPID) == 0);
        EXPECT(same_ns("/proc/self/ns/pid", "/proc/1/ns/pid")); // own ns is fixed
        pid_t g = fork();
        if (g == 0) _exit(getpid() == 2 && getppid() == 0 ? 0 : 1);
        EXPECT(g > 2); // our number for it is global
        EXPECT(reap(g) == 0);
        // Back to our own is fine.
        int up = open("/proc/self/ns/pid", O_RDONLY);
        EXPECT(setns(up, CLONE_NEWPID) == 0);
        _exit(0);
    }
    CHECK(reap(c) == 0);
    close(fd);
    close(go[0]);
    close(go[1]); // the init reads EOF and exits
    CHECK(reap(h) == 0);
}

// kill(0) signals the caller's whole process group, members outside its
// namespace included (as Linux); a failed first clone still leaves pid 1.
static volatile int usr1;
static void on_usr1(int s) {
    (void)s;
    usr1++;
}

static void t_group(void) {
    pid_t h = fork();
    if (h == 0) {
        signal(SIGUSR1, on_usr1);
        EXPECT(setpgid(0, 0) == 0);
        EXPECT(unshare(CLONE_NEWPID) == 0);
        // Fails before any number is taken; so does a thread clone.
        EXPECT(syscall(SYS_clone3, (void *)0, 8) == -1 && errno == EINVAL);
        EXPECT(syscall(SYS_clone, CLONE_SIGHAND | SIGCHLD, 0, 0, 0, 0) == -1 && errno == EINVAL);
        // A bad parent_tid pointer doesn't fail the clone.
        pid_t c = (pid_t)syscall(SYS_clone, CLONE_PARENT_SETTID | SIGCHLD, 0, (void *)8, 0, 0);
        errno = 0;
        int nice0 = getpriority(PRIO_PROCESS, 0);
        if (c == 0) {
            if (getpid() != 1 || getpgrp() != 0) _exit(1);
            // PRIO_USER reaches only processes visible here: just us.
            if (setpriority(PRIO_USER, 0, nice0 + 3) != 0) _exit(2);
            errno = 0;
            if (getpriority(PRIO_USER, 0) != nice0 + 3 || errno) _exit(3);
            _exit(kill(0, SIGUSR1) == 0 ? 0 : 1);
        }
        EXPECT(c > 0 && reap(c) == 0);
        errno = 0;
        EXPECT(getpriority(PRIO_PROCESS, 0) == nice0 && errno == 0);
        for (int i = 0; i < 100 && !usr1; i++) msleep(10);
        EXPECT(usr1 == 1);
        _exit(0);
    }
    CHECK(reap(h) == 0);
}

// clone(CLONE_NEWPID) and nesting up to 32 levels.
static int depth(int n) {
    if (unshare(CLONE_NEWPID) != 0) return errno == ENOSPC ? n : -1;
    pid_t c = fork();
    if (c == 0) _exit(getpid() == 1 ? depth(n + 1) : 255);
    return reap(c);
}

static void t_nesting(void) {
    pid_t c = (pid_t)syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
    if (c == 0) _exit(getpid() == 1 ? 0 : 1);
    CHECK(c > 1 && reap(c) == 0);
    pid_t h = fork();
    if (h == 0) _exit(depth(1)); // levels 1..32 made: 33 refused
    CHECK(reap(h) == 33);
    // A thread can't move into another namespace.
    CHECK(syscall(SYS_clone, CLONE_NEWPID | CLONE_THREAD | CLONE_SIGHAND | CLONE_VM, 0, 0, 0,
                  0) == -1 &&
          errno == EINVAL);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    t_init_exit();
    t_setns();
    t_nesting();
    t_group();
    t_unshare(); // last: it changes our pid_for_children
    if (fails == 0) printf("TEST PASS pidns\n");
    return fails != 0;
}
