// openat2 (RESOLVE_*), pidfd_open / pidfd_send_signal / pidfd_getfd, waitid.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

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

    // RESOLVE_NO_MAGICLINKS: /proc/self/fd/N is refused.
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", d);
    CHECK((fd = o2(AT_FDCWD, p, O_RDONLY, 0)) >= 0);
    close(fd);
    CHECK(o2(AT_FDCWD, p, O_RDONLY, RESOLVE_NO_MAGICLINKS) == -1 && errno == ELOOP);
    close(root);
    close(d);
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
    k = fork();
    if (k == 0) {
        raise(SIGSTOP);
        _exit(3);
    }
    CHECK(waitid(P_PID, k, &si, WSTOPPED) == 0 && si.si_code == CLD_STOPPED && si.si_status == SIGSTOP);
    kill(k, SIGCONT);
    CHECK(waitid(P_PID, k, &si, WCONTINUED) == 0 && si.si_code == CLD_CONTINUED && si.si_status == SIGCONT);
    CHECK(waitid(P_ALL, 0, &si, WEXITED) == 0 && si.si_pid == k && si.si_status == 3);
    CHECK(waitid(P_ALL, 0, &si, 0) == -1 && errno == EINVAL);
    CHECK(waitid(P_PID, 0, &si, WEXITED) == -1 && errno == EINVAL);
    CHECK(waitid(9, 0, &si, WEXITED) == -1 && errno == EINVAL);
    CHECK(waitid(P_ALL, 0, &si, WEXITED) == -1 && errno == ECHILD);
    CHECK(waitid(P_PGID, 0, &si, WEXITED) == -1 && errno == ECHILD);
    close(me);
}

int main(void) {
    openat2_tests();
    pidfd_tests();
    printf("TEST PASS procfd\n");
    return 0;
}
