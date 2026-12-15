// Time namespaces: unshare(CLONE_NEWTIME), /proc/<pid>/timens_offsets,
// offsets of CLOCK_MONOTONIC/BOOTTIME (clock_gettime, /proc/uptime,
// sysinfo, absolute sleeps), freezing on first entry, setns.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static double now(clockid_t c) {
    struct timespec t;
    clock_gettime(c, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static double uptime(void) {
    char b[64] = {0};
    int fd = open("/proc/uptime", O_RDONLY);
    CHECK(fd >= 0 && read(fd, b, sizeof b - 1) > 0);
    close(fd);
    return atof(b);
}

static int write_offsets(const char *s) {
    int fd = open("/proc/self/timens_offsets", O_WRONLY);
    CHECK(fd >= 0);
    int r = write(fd, s, strlen(s));
    int e = errno;
    close(fd);
    errno = e;
    return r < 0 ? -1 : 0;
}

static void link_of(const char *path, char *out) {
    ssize_t n = readlink(path, out, 63);
    CHECK(n > 0);
    out[n] = 0;
}

static void *thread_fn(void *a) {
    return a;
}

static int status(pid_t p) {
    int st;
    CHECK(waitpid(p, &st, 0) == p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    if (argc > 1) {
        // After execve: in the namespace for children; the vDSO's clock
        // (libc) and the syscall's carry its offset.
        char a[64], c2[64];
        link_of("/proc/self/ns/time", a);
        link_of("/proc/self/ns/time_for_children", c2);
        struct timespec ts;
        syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts);
        _exit(strcmp(a, c2) != 0 ? 2 : now(CLOCK_MONOTONIC) < 3000 ? 3 : ts.tv_sec < 3000 ? 4 : 0);
    }
    char buf[256] = {0}, t0[64], tc[64], t1[64];
    int fd = open("/proc/self/timens_offsets", O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, sizeof buf - 1) > 0);
    close(fd);
    CHECK(strcmp(buf, "monotonic           0         0\nboottime            0         0\n") == 0);
    // The initial namespace is in use: its offsets are fixed.
    CHECK(write_offsets("monotonic 5 0\n") == -1 && errno == EACCES);

    link_of("/proc/self/ns/time", t0);
    CHECK(unshare(CLONE_NEWTIME) == 0);
    link_of("/proc/self/ns/time", t1);
    link_of("/proc/self/ns/time_for_children", tc);
    CHECK(strcmp(t0, t1) == 0 && strcmp(t0, tc) != 0 && strncmp(tc, "time:[", 6) == 0);
    // Threads stay in the process's namespace.
    pthread_t th0;
    CHECK(pthread_create(&th0, 0, thread_fn, 0) == 0 && pthread_join(th0, 0) == 0);
    CHECK(write_offsets("monotonic -999999999 0\n") == -1 && errno == ERANGE);
    CHECK(write_offsets("realtime 5 0\n") == -1 && errno == EINVAL);
    CHECK(write_offsets("monotonic 1000 0\nboottime 2000 500000000\n") == 0);
    CHECK(write_offsets("1 1000 0\n") == 0); // clock by id, as util-linux writes
    fd = open("/proc/self/timens_offsets", O_RDONLY);
    memset(buf, 0, sizeof buf);
    CHECK(read(fd, buf, sizeof buf - 1) > 0);
    close(fd);
    CHECK(strcmp(buf, "monotonic        1000         0\nboottime         2000 500000000\n") == 0);
    // The caller itself stays in the old namespace.
    double m = now(CLOCK_MONOTONIC), b = now(CLOCK_BOOTTIME), u = uptime();
    CHECK(m < 900);
    printf("offsets ok\n");

    int pipefd[2];
    CHECK(pipe(pipefd) == 0);
    pid_t c = fork();
    if (c == 0) {
        char l[64];
        link_of("/proc/self/ns/time", l);
        if (strcmp(l, tc) != 0)
            _exit(2);
        double cm = now(CLOCK_MONOTONIC), cb = now(CLOCK_BOOTTIME);
        if (cm - m < 999 || cm - m > 1005 || cb - b < 1999 || cb - b > 2005)
            _exit(3);
        if (now(CLOCK_MONOTONIC_COARSE) - m < 999 || now(CLOCK_BOOTTIME_ALARM) - b < 1999)
            _exit(4);
        if (uptime() - u < 1999)
            _exit(5);
        struct sysinfo si;
        if (sysinfo(&si) != 0 || si.uptime < 2000)
            _exit(6);
        // Absolute sleeps use the namespace's clock.
        struct timespec t;
        clock_gettime(CLOCK_MONOTONIC, &t);
        t.tv_nsec += 50000000;
        if (t.tv_nsec >= 1000000000) {
            t.tv_sec++;
            t.tv_nsec -= 1000000000;
        }
        double before = now(CLOCK_MONOTONIC);
        if (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, 0) != 0)
            _exit(7);
        double slept = now(CLOCK_MONOTONIC) - before;
        if (slept < 0.04 || slept > 2)
            _exit(8);
        // Realtime is not namespaced.
        if (now(CLOCK_REALTIME) - time(0) > 2)
            _exit(9);
        char x;
        read(pipefd[0], &x, 1); // stay alive for setns
        _exit(0);
    }
    // Entered by the child: offsets are fixed now.
    CHECK(write_offsets("monotonic 7 0\n") == -1 && errno == EACCES);
    // setns into the child's namespace moves our own clocks.
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/time", c);
    int nsfd = open(path, O_RDONLY);
    CHECK(nsfd >= 0);
    CHECK(setns(nsfd, CLONE_NEWTIME) == 0);
    close(nsfd);
    link_of("/proc/self/ns/time", t1);
    CHECK(strcmp(t1, tc) == 0);
    CHECK(now(CLOCK_MONOTONIC) - m > 999);
    CHECK(write(pipefd[1], "x", 1) == 1);
    CHECK(status(c) == 0);
    printf("child ok\n");

    // execve enters the namespace for children (exec_task_namespaces).
    pid_t e = fork();
    if (e == 0) {
        if (unshare(CLONE_NEWTIME) != 0 || write_offsets("monotonic 3000 0\n") != 0)
            _exit(5);
        execl("/proc/self/exe", argv[0], "exec", (char *)0);
        _exit(6);
    }
    CHECK(status(e) == 0);
    printf("exec ok\n");

    // nsfs ioctls (lsns uses them).
    int tf = open("/proc/self/ns/time", O_RDONLY);
    CHECK(tf >= 0 && ioctl(tf, 0xb703 /* NS_GET_NSTYPE */) == CLONE_NEWTIME);
    CHECK(ioctl(tf, 0xb702 /* NS_GET_PARENT */) == -1 && errno == EINVAL);
    int uf = ioctl(tf, 0xb701 /* NS_GET_USERNS */);
    CHECK(uf >= 0);
    struct stat a, b2;
    CHECK(fstat(uf, &a) == 0 && stat("/proc/self/ns/user", &b2) == 0 && a.st_ino == b2.st_ino);
    CHECK(ioctl(uf, 0xb703) == CLONE_NEWUSER);
    unsigned owner = 99;
    CHECK(ioctl(uf, 0xb704 /* NS_GET_OWNER_UID */, &owner) == 0 && owner == 0);
    CHECK(ioctl(uf, 0xb701) == -1 && errno == EPERM); // the initial one has none
    CHECK(ioctl(tf, 0xb704, &owner) == -1 && errno == EINVAL);
    close(uf);
    close(tf);

    // Owners across nested user namespaces: visible downward only.
    int up[2], down[2];
    CHECK(pipe(up) == 0 && pipe(down) == 0);
    struct stat init_user;
    CHECK(stat("/proc/self/ns/user", &init_user) == 0);
    pid_t k = fork();
    if (k == 0) {
        if (unshare(CLONE_NEWUSER) != 0 || unshare(CLONE_NEWUTS) != 0)
            _exit(2);
        int f = open("/proc/self/ns/uts", O_RDONLY);
        int u = ioctl(f, 0xb701);
        struct stat s1, s2;
        if (u < 0 || fstat(u, &s1) != 0 || stat("/proc/self/ns/user", &s2) != 0 || s1.st_ino != s2.st_ino)
            _exit(3);
        // Our user namespace's parent and owner are above us.
        int me = open("/proc/self/ns/user", O_RDONLY);
        if (ioctl(me, 0xb702) != -1 || errno != EPERM)
            _exit(4);
        if (ioctl(me, 0xb701) != -1 || errno != EPERM)
            _exit(5);
        char x;
        if (write(up[1], "r", 1) != 1 || read(down[0], &x, 1) != 1)
            _exit(6);
        _exit(0);
    }
    char x;
    CHECK(read(up[0], &x, 1) == 1);
    snprintf(path, sizeof path, "/proc/%d/ns/uts", k);
    int kf = open(path, O_RDONLY);
    int ku = ioctl(kf, 0xb701);
    CHECK(ku >= 0);
    snprintf(path, sizeof path, "/proc/%d/ns/user", k);
    struct stat ks, kus;
    CHECK(stat(path, &ks) == 0 && fstat(ku, &kus) == 0 && ks.st_ino == kus.st_ino);
    int kn = open(path, O_RDONLY);
    int kp = ioctl(kn, 0xb702);
    CHECK(kp >= 0 && fstat(kp, &kus) == 0 && kus.st_ino == init_user.st_ino);
    CHECK(write(down[1], "x", 1) == 1);
    CHECK(status(k) == 0);
    printf("TEST PASS timens\n");
    return 0;
}
