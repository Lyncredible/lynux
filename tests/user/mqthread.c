// mq_notify SIGEV_THREAD: the kernel sends the 32-byte cookie to a netlink
// socket (last byte 1 on a message, 2 when the registration is removed);
// glibc's mq_notify runs the function in a new thread from it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <mqueue.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

static char cookie[32];

static long notify(int q, int how, int signo, void *ptr) {
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = how;
    ev.sigev_signo = signo;
    ev.sigev_value.sival_ptr = ptr;
    return syscall(SYS_mq_notify, q, &ev);
}

// What arrives on `s` within 1 s.
static void got(const char *label, int s) {
    struct pollfd p = {s, POLLIN, 0};
    if (poll(&p, 1, 1000) != 1) {
        printf("%s: nothing\n", label);
        return;
    }
    unsigned char b[64];
    struct sockaddr_nl a;
    socklen_t al = sizeof a;
    memset(&a, 0xff, sizeof a);
    ssize_t n = recvfrom(s, b, sizeof b, MSG_DONTWAIT, (struct sockaddr *)&a, &al);
    printf("%s: %zd bytes, cookie %d, last byte %d, from family %d pid %u groups %u len %u\n", label, n,
           n == 32 && !memcmp(b, cookie, 31), n > 0 ? b[n - 1] : -1, a.nl_family, a.nl_pid, a.nl_groups,
           al);
}

static void none(const char *label, int s) {
    struct pollfd p = {s, POLLIN, 0};
    printf("%s: %s\n", label, poll(&p, 1, 100) == 0 ? "nothing" : "something");
}

static void err(const char *label, long r) { printf("%s: %ld errno %d\n", label, r, r < 0 ? errno : 0); }

static void tick(int sig) { (void)sig; }

static int blk_q, blk_s;
// Written by the worker before it releases blk_done; read only after an
// acquire load of blk_done sees 1.
static long blk_r = -2;
static int blk_done;
static void *blocked(void *a) {
    (void)a;
    blk_r = notify(blk_q, SIGEV_THREAD, blk_s, cookie);
    __atomic_store_n(&blk_done, 1, __ATOMIC_RELEASE);
    return 0;
}
static int done(void) { return __atomic_load_n(&blk_done, __ATOMIC_ACQUIRE); }

static volatile int ran;
static volatile int seen_val;
static void fn(union sigval v) {
    seen_val = v.sival_int;
    ran = 1;
}

int main(void) {
    for (int i = 0; i < 31; i++)
        cookie[i] = 'a' + i % 26;
    cookie[31] = 9;
    struct mq_attr at = {0, 4, 16, 0};
    mq_unlink("/mqt");
    int q = mq_open("/mqt", O_RDWR | O_CREAT, 0600, &at);
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    err("register", notify(q, SIGEV_THREAD, s, cookie));
    none("before a message", s);
    mq_send(q, "m", 1, 0);
    got("message", s);
    char buf[16];
    mq_receive(q, buf, sizeof buf, 0);
    mq_send(q, "m", 1, 0);
    none("once only", s);
    mq_receive(q, buf, sizeof buf, 0);
    err("register again", notify(q, SIGEV_THREAD, s, cookie));
    err("busy", notify(q, SIGEV_NONE, 0, 0));
    err("remove", syscall(SYS_mq_notify, q, 0));
    got("removed", s);
    err("register for close", notify(q, SIGEV_THREAD, s, cookie));
    int q2 = dup(q);
    close(q2);
    got("closed a descriptor", s);
    // Errors.
    err("bad fd", notify(q, SIGEV_THREAD, 999, cookie));
    int p[2];
    pipe(p);
    err("pipe", notify(q, SIGEV_THREAD, p[0], cookie));
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    err("udp socket", notify(q, SIGEV_THREAD, u, cookie));
    err("bad cookie", notify(q, SIGEV_THREAD, s, (void *)8));
    err("bad cookie, bad fd", notify(q, SIGEV_THREAD, 999, (void *)8));
    err("bad queue", notify(p[0], SIGEV_THREAD, s, cookie));
    none("after errors", s);
    int d = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE);
    err("dgram netlink", notify(q, SIGEV_THREAD, d, cookie));
    close(d);
    mq_send(q, "m", 1, 0);
    mq_receive(q, buf, sizeof buf, 0);
    err("after its socket closed", notify(q, SIGEV_NONE, 0, 0));
    syscall(SYS_mq_notify, q, 0);
    // glibc's SIGEV_THREAD.
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_THREAD;
    ev.sigev_notify_function = fn;
    ev.sigev_value.sival_int = 77;
    err("glibc mq_notify", mq_notify(q, &ev));
    mq_send(q, "m", 1, 0);
    for (int i = 0; i < 200 && !ran; i++)
        usleep(10000);
    printf("glibc thread ran %d value %d\n", ran, seen_val);
    // Backpressure: each cookie is charged to the socket from registration
    // on. With removals left unread, a registration finally blocks (here:
    // interrupted by a timer); reading makes room again.
    int s2 = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = tick;
    sigaction(SIGALRM, &sa, 0);
    int n = 0, e = 0;
    for (; n < 20000; n++) {
        struct itimerval it = {{0, 0}, {0, 200000}};
        setitimer(ITIMER_REAL, &it, 0);
        long r = notify(q, SIGEV_THREAD, s2, cookie);
        e = errno;
        struct itimerval off = {{0, 0}, {0, 0}};
        setitimer(ITIMER_REAL, &off, 0);
        if (r < 0)
            break;
        syscall(SYS_mq_notify, q, 0);
    }
    printf("full: blocked after over 100 removals %d, errno %d\n", n > 100 && n < 20000, e);
    int qd = q;
    struct pollfd pq = {s2, POLLIN, 0};
    unsigned char b[64];
    recv(s2, b, sizeof b, 0);
    struct itimerval it = {{0, 0}, {0, 200000}};
    setitimer(ITIMER_REAL, &it, 0);
    long r = notify(qd, SIGEV_THREAD, s2, cookie);
    struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &off, 0);
    printf("after reading one: %ld\n", r);
    // A registration already blocked on the full socket resumes when
    // another thread reads a cookie.
    syscall(SYS_mq_notify, q, 0);
    for (int k = 0; k < 20000; k++) {
        struct itimerval t1 = {{0, 0}, {0, 200000}};
        setitimer(ITIMER_REAL, &t1, 0);
        long rr = notify(q, SIGEV_THREAD, s2, cookie);
        setitimer(ITIMER_REAL, &off, 0);
        if (rr < 0)
            break;
        n++;
        syscall(SYS_mq_notify, q, 0);
    }
    blk_q = q;
    blk_s = s2;
    pthread_t bt;
    int pc = pthread_create(&bt, 0, blocked, 0);
    if (pc) {
        printf("pthread_create: %d\n", pc);
        return 1;
    }
    usleep(300000);
    printf("blocked registration: still waiting %d\n", !done());
    recv(s2, b, sizeof b, 0);
    n--;
    for (int k = 0; k < 200 && !done(); k++)
        usleep(10000);
    if (!done()) {
        // Still blocked: fail now rather than join a thread that never ends.
        printf("after another thread reads one: still blocked\n");
        return 1;
    }
    pthread_join(bt, 0);
    printf("after another thread reads one: resumed 1, result %ld\n", blk_r);
    n++;
    // Its cookie arrives on removal, after the n queued ones.
    syscall(SYS_mq_notify, q, 0);
    int got2 = 0, bad = 0;
    while (poll(&pq, 1, 0) == 1 && recv(s2, b, sizeof b, MSG_DONTWAIT) == 32) {
        got2++;
        bad += b[31] != 2 || memcmp(b, cookie, 31);
    }
    printf("drained: all %d, removed cookies %d\n", got2 == n, bad == 0);
    printf("register after draining: %ld\n", notify(q, SIGEV_THREAD, s2, cookie));
    syscall(SYS_mq_notify, q, 0);
    close(s2);
    printf("TEST PASS mqthread\n");
    return 0;
}
