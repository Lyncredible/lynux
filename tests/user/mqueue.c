// POSIX message queues: open/attributes/limits, priority order, blocking
// and timeouts, poll, notification, getsetattr, unlink, the mqueue
// filesystem, and per-IPC-namespace isolation.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); \
            fails++;                                                              \
        }                                                                         \
    } while (0)

static char buf[8192];

static const char *slurp(const char *path) {
    buf[0] = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return "";
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    return buf;
}

// The status line through an open queue descriptor (closing another
// descriptor of the queue would drop our notification, as Linux).
static const char *status(mqd_t q) {
    int n = pread(q, buf, sizeof buf - 1, 0);
    buf[n > 0 ? n : 0] = 0;
    return buf;
}

static struct timespec in_ms(int ms) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    t.tv_nsec += (long)ms * 1000000;
    t.tv_sec += t.tv_nsec / 1000000000;
    t.tv_nsec %= 1000000000;
    return t;
}

static long ms_since(struct timespec a) {
    struct timespec b;
    clock_gettime(CLOCK_MONOTONIC, &b);
    return (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
}

static volatile siginfo_t note;
static void on_note(int s, siginfo_t *si, void *u) {
    (void)s, (void)u;
    note = *si;
}

int main(int argc, char **argv) {
    // Re-executed: is descriptor argv[2] gone?
    if (argc > 2 && strcmp(argv[1], "probe") == 0)
        return fcntl(atoi(argv[2]), F_GETFD) == -1 && errno == EBADF ? 0 : 1;
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(60);
    mkdir("/dev/mqueue", 01777);
    CHECK(mount("mqueue", "/dev/mqueue", "mqueue", 0, 0) == 0);
    mq_unlink("/t");

    // Open, attributes and limits.
    CHECK(mq_open("/nosuch", O_RDONLY) == (mqd_t)-1 && errno == ENOENT);
    struct mq_attr a = {.mq_maxmsg = 4, .mq_msgsize = 64};
    mqd_t q = mq_open("/t", O_RDWR | O_CREAT | O_EXCL, 0640, &a);
    CHECK(q != (mqd_t)-1);
    CHECK(mq_open("/t", O_RDWR | O_CREAT | O_EXCL, 0640, &a) == (mqd_t)-1 && errno == EEXIST);
    struct mq_attr g;
    CHECK(mq_getattr(q, &g) == 0 && g.mq_maxmsg == 4 && g.mq_msgsize == 64 && g.mq_curmsgs == 0 &&
          g.mq_flags == 0);
    struct mq_attr bad = {.mq_maxmsg = 0, .mq_msgsize = 64};
    CHECK(mq_open("/b", O_RDWR | O_CREAT, 0600, &bad) == (mqd_t)-1 && errno == EINVAL);
    bad.mq_maxmsg = 70000;
    CHECK(mq_open("/b", O_RDWR | O_CREAT, 0600, &bad) == (mqd_t)-1 && errno == EINVAL);
    CHECK(mq_open("/a/b", O_RDWR | O_CREAT, 0600, 0) == (mqd_t)-1 && errno == EACCES);
    CHECK(mq_open("/t", O_RDWR | O_WRONLY) == (mqd_t)-1 && errno == EINVAL);
    mqd_t d = mq_open("/d", O_RDWR | O_CREAT, 0600, 0); // defaults
    CHECK(d != (mqd_t)-1 && mq_getattr(d, &g) == 0 && g.mq_maxmsg == 10 && g.mq_msgsize == 8192);
    CHECK(strcmp(slurp("/proc/sys/fs/mqueue/msg_max"), "10\n") == 0);
    CHECK(strcmp(slurp("/proc/sys/fs/mqueue/msgsize_max"), "8192\n") == 0);
    // RLIMIT_MSGQUEUE applies even with CAP_SYS_RESOURCE (we are root).
    {
        struct rlimit ol, zl;
        getrlimit(RLIMIT_MSGQUEUE, &ol);
        zl = (struct rlimit){0, ol.rlim_max};
        CHECK(setrlimit(RLIMIT_MSGQUEUE, &zl) == 0);
        struct mq_attr tiny = {.mq_maxmsg = 1, .mq_msgsize = 1};
        CHECK(mq_open("/r", O_RDWR | O_CREAT | O_EXCL, 0600, &tiny) == (mqd_t)-1 && errno == EMFILE);
        CHECK(setrlimit(RLIMIT_MSGQUEUE, &ol) == 0);
        mqd_t r = mq_open("/r", O_RDWR | O_CREAT | O_EXCL, 0600, &tiny);
        CHECK(r != (mqd_t)-1 && mq_close(r) == 0 && mq_unlink("/r") == 0);
    }
    puts("open ok");

    // Priority order, FIFO within a priority; sizes.
    CHECK(mq_send(q, "low1", 4, 1) == 0);
    CHECK(mq_send(q, "high", 4, 9) == 0);
    CHECK(mq_send(q, "low2", 5, 1) == 0);
    CHECK(mq_send(q, "x", 1, 40000) == -1 && errno == EINVAL);
    char big[100] = {0};
    CHECK(mq_send(q, big, 65, 0) == -1 && errno == EMSGSIZE);
    char m[64];
    unsigned pr;
    CHECK(mq_receive(q, m, 63, &pr) == -1 && errno == EMSGSIZE);
    CHECK(mq_getattr(q, &g) == 0 && g.mq_curmsgs == 3);
    CHECK(strncmp(slurp("/dev/mqueue/t"), "QSIZE:13 ", 9) == 0);
    CHECK(mq_receive(q, m, 64, &pr) == 4 && !memcmp(m, "high", 4) && pr == 9);
    CHECK(mq_receive(q, m, 64, &pr) == 4 && !memcmp(m, "low1", 4) && pr == 1);
    CHECK(mq_receive(q, m, 64, &pr) == 5 && !memcmp(m, "low2", 5));
    puts("order ok");

    // Full and empty: nonblocking EAGAIN, timeouts, poll.
    mqd_t nb = mq_open("/t", O_RDWR | O_NONBLOCK);
    CHECK(nb != (mqd_t)-1 && mq_getattr(nb, &g) == 0 && g.mq_flags == O_NONBLOCK);
    CHECK(mq_receive(nb, m, 64, 0) == -1 && errno == EAGAIN);
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    struct timespec dl = in_ms(200);
    CHECK(mq_timedreceive(q, m, 64, 0, &dl) == -1 && errno == ETIMEDOUT);
    CHECK(ms_since(t0) >= 190 && ms_since(t0) < 1000);
    struct timespec inval = {0, 2000000000};
    CHECK(mq_timedreceive(q, m, 64, 0, &inval) == -1 && errno == EINVAL);
    struct pollfd p = {.fd = q, .events = POLLIN | POLLOUT};
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLOUT);
    for (int i = 0; i < 4; i++) CHECK(mq_send(nb, "f", 1, 0) == 0);
    CHECK(mq_send(nb, "f", 1, 0) == -1 && errno == EAGAIN);
    dl = in_ms(100);
    CHECK(mq_timedsend(q, "f", 1, 0, &dl) == -1 && errno == ETIMEDOUT);
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
    // A blocked sender is woken by a receiver in another process.
    pid_t c = fork();
    if (c == 0) {
        usleep(100000);
        mq_receive(q, m, 64, 0);
        _exit(0);
    }
    clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(mq_send(q, "late", 4, 5) == 0 && ms_since(t0) >= 80);
    int ws;
    waitpid(c, &ws, 0);
    // Toggle O_NONBLOCK with mq_setattr.
    struct mq_attr na = {.mq_flags = O_NONBLOCK}, old;
    CHECK(mq_setattr(q, &na, &old) == 0 && old.mq_flags == 0 && old.mq_curmsgs == 4);
    CHECK(mq_send(q, "f", 1, 0) == -1 && errno == EAGAIN);
    na.mq_flags = 0;
    CHECK(mq_setattr(q, &na, 0) == 0);
    while (mq_receive(nb, m, 64, 0) > 0) {
    }
    puts("block ok");

    // Notification: once, on a message into an empty queue.
    struct sigaction sa = {.sa_sigaction = on_note, .sa_flags = SA_SIGINFO};
    sigaction(SIGUSR1, &sa, 0);
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    ev.sigev_value.sival_int = 77;
    CHECK(mq_notify(q, &ev) == 0);
    CHECK(mq_notify(q, &ev) == -1 && errno == EBUSY);
    char want[64];
    snprintf(want, sizeof want, "NOTIFY:0     SIGNO:%-5d NOTIFY_PID:%-6d", SIGUSR1, getpid());
    CHECK(strstr(status(q), want) != 0);
    c = fork();
    if (c == 0) {
        // Another process may not register; it sends.
        _exit(mq_notify(q, &ev) == -1 && errno == EBUSY && mq_send(q, "n", 1, 0) == 0 ? 0 : 1);
    }
    pid_t w;
    while ((w = waitpid(c, &ws, 0)) == -1 && errno == EINTR) {
    }
    CHECK(w == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    CHECK(note.si_signo == SIGUSR1 && note.si_code == SI_MESGQ && note.si_pid == c &&
          note.si_value.sival_int == 77);
    CHECK(strstr(status(q), "NOTIFY_PID:0 ") != 0); // one-shot
    note.si_signo = 0;
    CHECK(mq_notify(q, &ev) == 0);
    CHECK(mq_send(q, "n", 1, 0) == 0); // queue was not empty: no signal
    CHECK(note.si_signo == 0);
    CHECK(mq_notify(q, 0) == 0 && strstr(status(q), "NOTIFY_PID:0 ") != 0);
    // Closing any descriptor of the queue drops our registration.
    CHECK(mq_notify(q, &ev) == 0);
    close(open("/dev/mqueue/t", O_RDONLY));
    CHECK(strstr(status(q), "NOTIFY_PID:0 ") != 0);
    while (mq_receive(nb, m, 64, 0) > 0) {
    }
    // So does closing a dup of it.
    CHECK(mq_notify(q, &ev) == 0);
    int dd = dup(q);
    CHECK(dd >= 0 && close(dd) == 0);
    CHECK(mq_notify(q, &ev) == 0);
    // Not another process closing its inherited copy, or exiting with it.
    c = fork();
    if (c == 0) {
        close(q);
        _exit(0);
    }
    while ((w = waitpid(c, &ws, 0)) == -1 && errno == EINTR) {
    }
    c = fork();
    if (c == 0) _exit(0);
    while ((w = waitpid(c, &ws, 0)) == -1 && errno == EINTR) {
    }
    CHECK(mq_notify(q, &ev) == -1 && errno == EBUSY);
    CHECK(mq_notify(q, 0) == 0);
    // Descriptors are close-on-exec whether asked for or not.
    CHECK(fcntl(q, F_GETFD) == FD_CLOEXEC);
    c = fork();
    if (c == 0) {
        char n[16];
        snprintf(n, sizeof n, "%d", (int)q);
        execl("/proc/self/exe", "mqueue", "probe", n, (char *)0);
        _exit(9);
    }
    while ((w = waitpid(c, &ws, 0)) == -1 && errno == EINTR) {
    }
    CHECK(w == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    // A real-time notification that cannot be queued (RLIMIT_SIGPENDING):
    // the send still succeeds, the registration is used up.
    sigset_t rt, pend;
    sigemptyset(&rt);
    sigaddset(&rt, SIGRTMIN);
    sigprocmask(SIG_BLOCK, &rt, 0);
    struct rlimit ol, zl;
    getrlimit(RLIMIT_SIGPENDING, &ol);
    zl = (struct rlimit){0, ol.rlim_max};
    CHECK(setrlimit(RLIMIT_SIGPENDING, &zl) == 0);
    struct sigevent rev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGRTMIN};
    CHECK(mq_notify(q, &rev) == 0);
    CHECK(mq_send(q, "r", 1, 0) == 0);
    CHECK(mq_getattr(q, &g) == 0 && g.mq_curmsgs == 1);
    CHECK(strstr(status(q), "NOTIFY_PID:0 ") != 0);
    CHECK(setrlimit(RLIMIT_SIGPENDING, &ol) == 0);
    sigpending(&pend);
    CHECK(!sigismember(&pend, SIGRTMIN));
    sigprocmask(SIG_UNBLOCK, &rt, 0);
    while (mq_receive(nb, m, 64, 0) > 0) {
    }
    puts("notify ok");

    // The mqueue filesystem.
    struct statfs sf;
    CHECK(statfs("/dev/mqueue", &sf) == 0 && sf.f_type == 0x19800202);
    struct stat st;
    CHECK(stat("/dev/mqueue/t", &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0640);
    CHECK(strstr(slurp("/proc/filesystems"), "mqueue") != 0);
    int fd = open("/dev/mqueue/viafs", O_RDWR | O_CREAT, 0600);
    CHECK(fd >= 0);
    close(fd);
    mqd_t v = mq_open("/viafs", O_RDWR);
    CHECK(v != (mqd_t)-1 && mq_getattr(v, &g) == 0 && g.mq_maxmsg == 10);
    CHECK(unlink("/dev/mqueue/viafs") == 0);
    CHECK(mq_open("/viafs", O_RDWR) == (mqd_t)-1 && errno == ENOENT);
    CHECK(mq_send(v, "still", 5, 0) == 0); // usable until closed
    mq_close(v);
    CHECK(mq_unlink("/d") == 0 && mq_unlink("/d") == -1 && errno == ENOENT);
    mq_close(d);
    // Permissions: a different user cannot open a 0640 root queue for writing.
    c = fork();
    if (c == 0) {
        if (setuid(1000)) _exit(2);
        if (mq_open("/t", O_WRONLY) != (mqd_t)-1 || errno != EACCES) _exit(3);
        if (mq_unlink("/t") != -1 || errno != EACCES) _exit(4);
        _exit(0);
    }
    CHECK(waitpid(c, &ws, 0) == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    puts("fs ok");

    // A new IPC namespace has its own queues.
    c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWIPC | CLONE_NEWNS)) _exit(2);
        if (mq_open("/t", O_RDWR) != (mqd_t)-1 || errno != ENOENT) _exit(3);
        mqd_t z = mq_open("/inner", O_RDWR | O_CREAT, 0600, 0);
        if (z == (mqd_t)-1) _exit(4);
        // Remounted, /dev/mqueue shows this namespace's queues.
        if (mount("mqueue", "/dev/mqueue", "mqueue", 0, 0)) _exit(5);
        if (access("/dev/mqueue/inner", F_OK) || !access("/dev/mqueue/t", F_OK)) _exit(6);
        _exit(0);
    }
    CHECK(waitpid(c, &ws, 0) == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    CHECK(access("/dev/mqueue/inner", F_OK) == -1);
    CHECK(mq_close(q) == 0 && mq_unlink("/t") == 0);
    puts("ns ok");

    if (!fails) puts("TEST PASS mqueue");
    return fails != 0;
}
