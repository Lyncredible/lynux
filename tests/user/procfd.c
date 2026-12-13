// openat2 (RESOLVE_*), pidfd_open / pidfd_send_signal / pidfd_getfd, waitid.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)
#define STAGE(s) do { const char *m = "STAGE " s "\n"; (void)!write(2, m, strlen(m)); } while (0)

static int o2(int dfd, const char *p, unsigned long long flags, unsigned long long res) {
    struct open_how h = {.flags = flags, .resolve = res};
    return syscall(SYS_openat2, dfd, p, &h, sizeof h);
}
static int pidfd_open(pid_t p, unsigned f) { return syscall(SYS_pidfd_open, p, f); }
static int pidfd_send(int fd, int sig) { return syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0); }
static int pidfd_getfd(int fd, int t) { return syscall(SYS_pidfd_getfd, fd, t, 0); }

static void openat2_tests(void) {
    mkdir("/tmp/o2", 0755);
    mkdir("/tmp/o2/d", 0755);
    close(open("/tmp/o2/d/f", O_CREAT | O_WRONLY, 0644));
    unlink("/tmp/o2/abs"), unlink("/tmp/o2/up"), unlink("/tmp/o2/dsym");
    CHECK(symlink("/d/f", "/tmp/o2/abs") == 0);
    CHECK(symlink("../o2/d/f", "/tmp/o2/up") == 0);
    CHECK(symlink("d", "/tmp/o2/dsym") == 0);
    int d = open("/tmp/o2", O_DIRECTORY | O_RDONLY);
    CHECK(d >= 0);

    // Argument checks.
    struct open_how h = {.flags = O_RDONLY};
    CHECK(syscall(SYS_openat2, d, "d/f", &h, 16) == -1 && errno == EINVAL);
    struct { struct open_how h; unsigned long long extra; } big = {.h = {.flags = O_RDONLY}};
    int fd = syscall(SYS_openat2, d, "d/f", &big, sizeof big);
    CHECK(fd >= 0);
    close(fd);
    big.extra = 1;
    CHECK(syscall(SYS_openat2, d, "d/f", &big, sizeof big) == -1 && errno == E2BIG);
    CHECK(o2(d, "d/f", O_RDONLY, 0x40) == -1 && errno == EINVAL);
    CHECK(o2(d, "d/f", O_RDONLY, RESOLVE_BENEATH | RESOLVE_IN_ROOT) == -1 && errno == EINVAL);
    h = (struct open_how){.flags = O_RDONLY, .mode = 0644};
    CHECK(syscall(SYS_openat2, d, "d/f", &h, sizeof h) == -1 && errno == EINVAL);
    h = (struct open_how){.flags = 1ULL << 40};
    CHECK(syscall(SYS_openat2, d, "d/f", &h, sizeof h) == -1 && errno == EINVAL);

    // RESOLVE_BENEATH: no escape by "..", absolute paths or absolute links.
    CHECK((fd = o2(d, "d/f", O_RDONLY, RESOLVE_BENEATH)) >= 0);
    close(fd);
    CHECK((fd = o2(d, "d/../d/f", O_RDONLY, RESOLVE_BENEATH)) >= 0);
    close(fd);
    CHECK(o2(d, "../o2/d/f", O_RDONLY, RESOLVE_BENEATH) == -1 && errno == EXDEV);
    CHECK(o2(d, "/tmp/o2/d/f", O_RDONLY, RESOLVE_BENEATH) == -1 && errno == EXDEV);
    CHECK(o2(d, "abs", O_RDONLY, RESOLVE_BENEATH) == -1 && errno == EXDEV);
    CHECK(o2(d, "up", O_RDONLY, RESOLVE_BENEATH) == -1 && errno == EXDEV);
    CHECK((fd = o2(d, "newfile", O_CREAT | O_WRONLY, RESOLVE_BENEATH)) >= 0);
    close(fd);
    CHECK(access("/tmp/o2/newfile", F_OK) == 0);

    // RESOLVE_IN_ROOT: the directory acts as "/".
    CHECK((fd = o2(d, "/d/f", O_RDONLY, RESOLVE_IN_ROOT)) >= 0);
    close(fd);
    CHECK((fd = o2(d, "../../../d/f", O_RDONLY, RESOLVE_IN_ROOT)) >= 0);
    close(fd);
    CHECK((fd = o2(d, "abs", O_RDONLY, RESOLVE_IN_ROOT)) >= 0); // "/d/f" inside
    close(fd);
    CHECK(o2(d, "/etc/passwd", O_RDONLY, RESOLVE_IN_ROOT) == -1 && errno == ENOENT);

    // RESOLVE_NO_SYMLINKS: any followed link fails; O_PATH|O_NOFOLLOW on the
    // last component is allowed.
    CHECK(o2(d, "dsym/f", O_RDONLY, RESOLVE_NO_SYMLINKS) == -1 && errno == ELOOP);
    CHECK(o2(d, "dsym", O_RDONLY, RESOLVE_NO_SYMLINKS) == -1 && errno == ELOOP);
    CHECK((fd = o2(d, "dsym", O_PATH | O_NOFOLLOW, RESOLVE_NO_SYMLINKS)) >= 0);
    close(fd);

    // RESOLVE_NO_XDEV: crossing into /proc fails.
    int root = open("/", O_DIRECTORY | O_RDONLY);
    CHECK(o2(root, "proc/self/status", O_RDONLY, RESOLVE_NO_XDEV) == -1 && errno == EXDEV);
    CHECK((fd = o2(d, "d/f", O_RDONLY, RESOLVE_NO_XDEV)) >= 0);
    close(fd);
    // RESOLVE_CACHED: success only from caches, else EAGAIN. Lynux can't
    // guarantee a cache-only walk, so it always says EAGAIN.
    struct utsname u;
    CHECK(uname(&u) == 0);
    int lynux = strstr(u.release, "lynux") != NULL;
    fd = o2(d, "d/f", O_RDONLY, RESOLVE_CACHED);
    CHECK(lynux ? (fd == -1 && errno == EAGAIN) : (fd >= 0 || errno == EAGAIN));
    if (fd >= 0) close(fd);
    CHECK(o2(d, "d/f", O_RDONLY, RESOLVE_CACHED | RESOLVE_BENEATH) == -1 ? errno == EAGAIN : !lynux);
    // An absolute path starts in the root's mount, wherever the cwd is;
    // leaving the cwd's mount by ".." is a crossing.
    char cwd[256];
    CHECK(getcwd(cwd, sizeof cwd) != NULL && chdir("/proc") == 0);
    CHECK((fd = o2(AT_FDCWD, "/etc/passwd", O_RDONLY, RESOLVE_NO_XDEV)) >= 0);
    close(fd);
    int procd = open(".", O_DIRECTORY | O_RDONLY);
    CHECK((fd = o2(procd, "/etc/passwd", O_RDONLY, RESOLVE_NO_XDEV)) >= 0);
    close(fd);
    CHECK(o2(AT_FDCWD, "../etc/passwd", O_RDONLY, RESOLVE_NO_XDEV) == -1 && errno == EXDEV);
    CHECK((fd = o2(procd, "self/status", O_RDONLY, RESOLVE_NO_XDEV)) >= 0);
    close(fd);
    close(procd);
    CHECK(chdir(cwd) == 0);

    // RESOLVE_NO_MAGICLINKS: /proc/self/fd/N is refused.
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", d);
    CHECK((fd = o2(AT_FDCWD, p, O_RDONLY, 0)) >= 0);
    close(fd);
    CHECK(o2(AT_FDCWD, p, O_RDONLY, RESOLVE_NO_MAGICLINKS) == -1 && errno == ELOOP);
    // The final entry and O_TMPFILE's directory are covered too.
    CHECK(o2(root, "proc", O_CREAT | O_RDONLY, RESOLVE_NO_XDEV) == -1 && errno == EXDEV);
    CHECK(o2(d, "..", O_TMPFILE | O_RDWR, RESOLVE_BENEATH) == -1 && errno == EXDEV);
    CHECK((fd = o2(d, "d", O_TMPFILE | O_RDWR, RESOLVE_BENEATH)) >= 0);
    close(fd);
    // O_TMPFILE resolves its directory (plain openat too).
    CHECK((fd = open("/tmp/o2", O_TMPFILE | O_RDWR, 0600)) >= 0);
    close(fd);
    CHECK(open("/tmp/o2/missing", O_TMPFILE | O_RDWR, 0600) == -1 && errno == ENOENT);
    CHECK(open("/tmp/o2/d/f", O_TMPFILE | O_RDWR, 0600) == -1 && errno == ENOTDIR);
    CHECK(open("/tmp/o2", O_TMPFILE | O_RDONLY, 0600) == -1 && errno == EINVAL);
    close(root);
    close(d);
}

// Concurrent raw set*id calls (no glibc all-thread broadcast) from two
// threads changing different ids: each must always read back its own last
// value, i.e. neither update may be lost.
static atomic_int stop_ids;
static void *gid_flipper(void *a) {
    (void)a;
    for (int i = 0; !atomic_load(&stop_ids); i++) {
        gid_t want = (i & 1) ? 2000 : 0, r, e, sv;
        if (syscall(SYS_setresgid, -1, want, -1)) return (void *)1;
        if (getresgid(&r, &e, &sv) || e != want || sv != 2000) return (void *)2;
    }
    return NULL;
}
static void cred_race(void) {
    // Saved ids keep both values of each toggle permitted while unprivileged.
    CHECK(syscall(SYS_setresgid, 0, 0, 2000) == 0);
    pthread_t t;
    CHECK(pthread_create(&t, NULL, gid_flipper, NULL) == 0);
    for (int i = 0; i < 20000; i++) {
        uid_t want = (i & 1) ? 1000 : 0, r, e, sv;
        CHECK(syscall(SYS_setresuid, -1, want, -1) == 0);
        CHECK(getresuid(&r, &e, &sv) == 0 && e == want && r == 0 && sv == 0);
    }
    STAGE("cred-race-loop-done");
    atomic_store(&stop_ids, 1);
    void *rv;
    CHECK(pthread_join(t, &rv) == 0 && rv == NULL);
    STAGE("cred-race-joined");
}

// Cross-process access (pidfd_getfd, process_vm_readv, ptrace attach) needs
// matching credentials or privilege.
static void access_tests(void) {
    int me = pidfd_open(getpid(), 0);
    if (geteuid() != 0) {
        // Host run as a normal user: root's init is off limits.
        int init = pidfd_open(1, 0);
        CHECK(init >= 0 && pidfd_getfd(init, 0) == -1 && errno == EPERM);
        close(init);
        close(me);
        return;
    }
    int pp[2];
    CHECK(pipe(pp) == 0);
    pid_t r = fork();
    if (r == 0) {
        cred_race();
        _exit(0);
    }
    int rst;
    STAGE("cred-race-started");
    CHECK(waitpid(r, &rst, 0) == r && WIFEXITED(rst) && WEXITSTATUS(rst) == 0);
    STAGE("cred-race-done");
    pid_t k = fork();
    if (k == 0) {
        // Drop to uid/gid 1000: the root parent is no longer accessible.
        if (setgid(1000) || setuid(1000)) _exit(10);
        if (getuid() != 1000 || geteuid() != 1000 || getgid() != 1000) _exit(11);
        if (setuid(0) != -1 || errno != EPERM) _exit(12);
        if (prctl(PR_GET_DUMPABLE) != 0) _exit(13); // creds changed
        int pf = pidfd_open(getppid(), 0);
        if (pf < 0) _exit(14);
        if (pidfd_getfd(pf, pp[0]) != -1 || errno != EPERM) _exit(15);
        char buf[4];
        struct iovec l = {buf, 4}, r = {&k, 4};
        if (process_vm_readv(getppid(), &l, 1, &r, 1, 0) != -1 || errno != EPERM) _exit(16);
        if (ptrace(PTRACE_ATTACH, getppid(), 0, 0) != -1 || errno != EPERM) _exit(17);
        // Signals need matching ids too, including the sig-0 probe; SIGCONT
        // within the session is allowed.
        if (pidfd_send(pf, 0) != -1 || errno != EPERM) _exit(21);
        if (pidfd_send(pf, SIGUSR1) != -1 || errno != EPERM) _exit(22);
        if (kill(getppid(), 0) != -1 || errno != EPERM) _exit(23);
        if (syscall(SYS_tgkill, getppid(), getppid(), 0) != -1 || errno != EPERM) _exit(24);
        if (kill(getppid(), SIGCONT) != 0) _exit(25);
        // Its own dumpable child with the same ids is accessible.
        prctl(PR_SET_DUMPABLE, 1);
        int q[2];
        if (pipe(q)) _exit(18);
        pid_t g = fork();
        if (g == 0) {
            char c;
            read(q[0], &c, 1);
            _exit(0);
        }
        int pg = pidfd_open(g, 0);
        if (pidfd_send(pg, 0) != 0 || kill(g, 0) != 0) _exit(26);
        int dup = pidfd_getfd(pg, q[1]);
        if (dup < 0) _exit(19);
        close(q[1]);
        if (write(dup, "x", 1) != 1) _exit(20); // releases the grandchild
        close(dup);
        waitpid(g, NULL, 0);
        _exit(0);
    }
    int st;
    CHECK(waitpid(k, &st, 0) == k);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) printf("child exit %d\n", WEXITSTATUS(st));
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    // Root may access anyone.
    k = fork();
    if (k == 0) {
        if (setuid(1000)) _exit(1);
        pause();
        _exit(0);
    }
    usleep(50000);
    int pk = pidfd_open(k, 0);
    int dup = pidfd_getfd(pk, 1);
    CHECK(dup >= 0);
    close(dup);
    kill(k, SIGKILL);
    waitpid(k, NULL, 0);
    close(pk);
    close(pp[0]);
    close(pp[1]);
    close(me);
}

static void pidfd_tests(void) {
    CHECK(pidfd_open(0, 0) == -1 && errno == EINVAL);
    CHECK(pidfd_open(getpid(), 0x1) == -1 && errno == EINVAL);
    CHECK(pidfd_open(999999, 0) == -1 && errno == ESRCH);
    int me = pidfd_open(getpid(), 0);
    CHECK(me >= 0 && (fcntl(me, F_GETFD) & FD_CLOEXEC));
    CHECK(pidfd_send(me, 0) == 0);
    CHECK(pidfd_send(0, 0) == -1 && errno == EBADF);

    // pidfd_getfd: a duplicate (close-on-exec) of a descriptor of the target.
    int pp[2];
    CHECK(pipe(pp) == 0);
    int g = pidfd_getfd(me, pp[1]);
    CHECK(g >= 0 && g != pp[1] && (fcntl(g, F_GETFD) & FD_CLOEXEC));
    CHECK(write(g, "z", 1) == 1);
    char c;
    CHECK(read(pp[0], &c, 1) == 1 && c == 'z');
    CHECK(pidfd_getfd(me, 9999) == -1 && errno == EBADF);
    close(g);

    // Kill a child through its pidfd; poll reports exit; waitid(P_PIDFD).
    pid_t k = fork();
    if (k == 0) {
        for (;;) pause();
    }
    int pf = pidfd_open(k, 0);
    CHECK(pf >= 0);
    struct pollfd q = {.fd = pf, .events = POLLIN};
    CHECK(poll(&q, 1, 50) == 0);
    siginfo_t si;
    memset(&si, 0xff, sizeof si);
    CHECK(waitid(P_PIDFD, pf, &si, WEXITED | WNOHANG) == 0 && si.si_pid == 0);
    int nb = pidfd_open(k, O_NONBLOCK); // PIDFD_NONBLOCK
    CHECK(waitid(P_PIDFD, nb, &si, WEXITED) == -1 && errno == EAGAIN);
    CHECK(pidfd_send(pf, SIGTERM) == 0);
    CHECK(poll(&q, 1, 5000) == 1 && (q.revents & POLLIN));
    // WNOWAIT leaves it waitable.
    CHECK(waitid(P_PIDFD, pf, &si, WEXITED | WNOWAIT) == 0);
    CHECK(si.si_pid == k && si.si_signo == SIGCHLD && si.si_code == CLD_KILLED && si.si_status == SIGTERM);
    memset(&si, 0, sizeof si);
    CHECK(waitid(P_PIDFD, pf, &si, WEXITED) == 0 && si.si_pid == k && si.si_code == CLD_KILLED);
    CHECK(pidfd_send(pf, SIGTERM) == -1 && errno == ESRCH);
    CHECK(waitid(P_PIDFD, pf, &si, WEXITED) == -1 && errno == ECHILD);
    close(pf);
    close(nb);

    // waitid: exit status, stop/continue, argument errors.
    k = fork();
    if (k == 0) _exit(7);
    CHECK(waitid(P_PID, k, &si, WEXITED) == 0 && si.si_code == CLD_EXITED && si.si_status == 7 && si.si_pid == k);
    // Keep the resumed child alive until its continuation is consumed.
    int gate[2];
    CHECK(pipe(gate) == 0);
    k = fork();
    if (k == 0) {
        close(gate[1]);
        raise(SIGSTOP);
        if (read(gate[0], &c, 1) != 1) _exit(4);
        _exit(3);
    }
    STAGE("waitid-stop1");
    CHECK(waitid(P_PID, k, &si, WSTOPPED) == 0 && si.si_code == CLD_STOPPED && si.si_status == SIGSTOP);
    STAGE("waitid-cont1");
    kill(k, SIGCONT);
    CHECK(waitid(P_PID, k, &si, WCONTINUED) == 0 && si.si_code == CLD_CONTINUED && si.si_status == SIGCONT);
    close(gate[0]);
    CHECK(write(gate[1], "x", 1) == 1);
    close(gate[1]);
    CHECK(waitid(P_ALL, 0, &si, WEXITED) == 0 && si.si_pid == k && si.si_status == 3);

    // Force the other ordering. A zombie left by WNOWAIT cannot
    // generate another job-control event, even with WNOHANG.
    k = fork();
    CHECK(k >= 0);
    if (!k) {
        raise(SIGSTOP);
        _exit(5);
    }
    STAGE("waitid-stop2");
    CHECK(waitid(P_PID, k, &si, WSTOPPED) == 0 && si.si_code == CLD_STOPPED);
    STAGE("waitid-cont2");
    CHECK(kill(k, SIGCONT) == 0);
    CHECK(waitid(P_PID, k, &si, WEXITED | WNOWAIT) == 0 && si.si_status == 5);
    CHECK(waitid(P_PID, k, &si, WCONTINUED | WNOHANG) == -1 && errno == ECHILD);
    CHECK(waitid(P_PID, k, &si, WSTOPPED | WNOHANG) == -1 && errno == ECHILD);
    CHECK(waitid(P_PID, k, &si, WCONTINUED) == -1 && errno == ECHILD);
    CHECK(waitid(P_PID, k, &si, WEXITED) == 0 && si.si_status == 5);
    // WNOWAIT still reports the child's resource usage.
    k = fork();
    if (k == 0) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        do clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1); while (t1.tv_sec == 0 && t1.tv_nsec < 50000000);
        _exit(0);
    }
    struct rusage ru;
    memset(&ru, 0, sizeof ru);
    CHECK(syscall(SYS_waitid, P_PID, k, &si, WEXITED | WNOWAIT, &ru) == 0 && si.si_pid == k);
    long us = ru.ru_utime.tv_sec * 1000000 + ru.ru_utime.tv_usec + ru.ru_stime.tv_sec * 1000000 + ru.ru_stime.tv_usec;
    CHECK(us >= 30000);
    memset(&ru, 0, sizeof ru);
    CHECK(syscall(SYS_waitid, P_PID, k, &si, WEXITED, &ru) == 0 && si.si_pid == k);
    CHECK(ru.ru_utime.tv_sec * 1000000 + ru.ru_utime.tv_usec + ru.ru_stime.tv_sec * 1000000 + ru.ru_stime.tv_usec >= 30000);
    CHECK(waitid(P_ALL, 0, &si, 0) == -1 && errno == EINVAL);
    CHECK(waitid(P_PID, 0, &si, WEXITED) == -1 && errno == EINVAL);
    CHECK(waitid(9, 0, &si, WEXITED) == -1 && errno == EINVAL);
    CHECK(waitid(P_ALL, 0, &si, WEXITED) == -1 && errno == ECHILD);
    CHECK(waitid(P_PGID, 0, &si, WEXITED) == -1 && errno == ECHILD);
    close(me);
}

int main(void) {
    STAGE("openat2");
    openat2_tests();
    STAGE("pidfd");
    pidfd_tests();
    STAGE("access");
    access_tests();
    STAGE("done");
    printf("TEST PASS procfd\n");
    return 0;
}
