// PIDFD_THREAD: pidfds of one thread, what they tell and take.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define T O_EXCL
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static int open_(int p, int f) { return E(syscall(SYS_pidfd_open, p, f)); }
static int send_(int fd, int s, int f) { return E(syscall(SYS_pidfd_send_signal, fd, s, 0, f)); }
static int polls(int fd) { struct pollfd p = {fd, POLLIN}; int r = poll(&p, 1, 0); return r < 0 ? -errno : p.revents; }
static volatile int go, tid, got;
static __thread int me;
static void hand(int s) { got = syscall(SYS_gettid); }
static void *body(void *a) { tid = syscall(SYS_gettid); while (!go) usleep(1000); if (go == 2) { char *v[] = {"x", "quit", 0}; execv("/proc/self/exe", v); } return 0; }
static pthread_t start(void) { pthread_t t; go = tid = 0, pthread_create(&t, 0, body, 0); while (!tid) usleep(1000); return t; }
static void info(const char *w, int fd) {
    char b[100], l[200];
    sprintf(b, "/proc/self/fdinfo/%d", fd);
    FILE *f = fopen(b, "r");
    printf("  %s:", w);
    while (fgets(l, 200, f)) if (!strncmp(l, "Pid", 3) || !strncmp(l, "flags", 5)) l[strcspn(l, "\n")] = 0, printf(" %s", !strncmp(l, "flags", 5) ? l : atoi(l + 4) == getpid() ? "self" : atoi(l + 4) == tid ? "thread" : l);
    printf(", F_GETFL %x\n", fcntl(fd, F_GETFL)), fclose(f);
}
static int thr(void *a) { usleep(50000); syscall(SYS_exit, 0); return 0; }
int main(int c, char **v) {
    if (c > 1) { usleep(50000); return 5; }
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    signal(SIGUSR1, hand);
    pthread_t t = start();
    puts("case: opening");
    int p = open_(getpid(), 0), pt = open_(getpid(), T), q = open_(tid, 0), qt = open_(tid, T);
    printf("  the leader %d, as a thread %d; another %d, as a thread %d; flags %d\n", p > 0, pt > 0, q, qt > 0, open_(getpid(), T << 1));
    info("leader", p), info("leader as a thread", pt), info("thread", qt);
    puts("case: signals");
    static const int fl[] = {0, 1, 2, 4, 3, 8};
    int fds[] = {p, pt, qt};
    for (int i = 0; i < 3; i++) for (int k = 0; k < 6; k++) if (fl[k] != 4) {
        got = 0;
        // Through the thread, but for the process: the leader leaves it.
        sigset_t m;
        sigemptyset(&m), sigaddset(&m, SIGUSR1);
        if (i == 2) pthread_sigmask(SIG_BLOCK, &m, 0);
        int r = send_(fds[i], SIGUSR1, fl[k]);
        usleep(10000), printf("  fd %d flags %d: %d, taken by %s\n", i, fl[k], r, !got ? "none" : got == getpid() ? "leader" : "thread"), pthread_sigmask(SIG_UNBLOCK, &m, 0);
    }
    puts("case: other uses");
    siginfo_t s;
    printf("  waitid %d %d, getfd %d %d\n", E(waitid(P_PIDFD, p, &s, WEXITED | WNOHANG)), E(waitid(P_PIDFD, qt, &s, WEXITED | WNOHANG)), E(syscall(SYS_pidfd_getfd, p, 1, 0)) > 0, E(syscall(SYS_pidfd_getfd, qt, 1, 0)) > 0);
    int c1 = fork(), st;
    if (!c1) _exit(-E(setns(qt, CLONE_NEWUTS)));
    waitpid(c1, &st, 0), printf("  a child's setns %d\n", st >> 8);
    puts("case: a thread ends");
    printf("  before %x %x %x\n", polls(p), polls(pt), polls(qt)), go = 1, pthread_join(t, 0), usleep(10000), printf("  after %x %x %x, signal %d\n", polls(p), polls(pt), polls(qt), send_(qt, 0, 0)), info("thread", qt), close(qt);
    puts("case: the leader ends first");
    int k = fork();
    if (!k) { start(); int f = open("/dev/null", 0); syscall(SYS_exit, 0); }
    usleep(50000);
    int a = open_(k, 0), b = open_(k, T);
    printf("  %d %d: %x %x, signals %d %d", a > 0, b > 0, polls(a), polls(b), send_(a, 0, 0), send_(b, 0, 0)), printf(", as a thread %d", send_(b, SIGUSR1, 0)), printf(", kill as thread %d", send_(b, SIGKILL, 1)), printf(", wait %d", E(waitpid(k, 0, WNOHANG))), send_(a, SIGKILL, 0), printf(", then %d", waitpid(k, 0, 0) == k), printf(", %x %x\n", polls(a), polls(b));
    puts("case: a thread execs");
    k = fork();
    if (!k) { start(), go = 2, pause(); }
    a = open_(k, 0), b = open_(k, T), usleep(30000);
    printf("  during %x %x", polls(a), polls(b)), waitpid(k, 0, 0), printf(", after %x %x\n", polls(a), polls(b));
    puts("case: a zombie");
    k = fork();
    if (!k) _exit(0);
    usleep(20000), a = open_(k, 0), b = open_(k, T), printf("  %d %d: %x %x", a > 0, b > 0, polls(a), polls(b)), printf(", waitid as a thread %d", E(waitid(P_PIDFD, b, &s, WEXITED))), printf(", then %x %x, open %d %d\n", polls(a), polls(b), open_(k, 0), open_(k, T));
    puts("case: clone");
    static char stack[65536];
    int fd = -1, n = E(clone(thr, stack + 65536, CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_PIDFD | CLONE_FILES | CLONE_FS, 0, &fd));
    tid = n, printf("  %d, a pidfd %d, %x", n > 0, fd > 0, polls(fd)), 0;
    struct pollfd w = {fd, POLLIN};
    printf(", woken %d", poll(&w, 1, 5000)), printf(", later %x\n", polls(fd));
    n = E(clone(thr, stack + 65536, CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_PIDFD | CLONE_FILES | CLONE_FS, 0, &fd));
    struct epoll_event ev = {EPOLLIN | EPOLLET}, out;
    int ep = epoll_create1(0);
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev), printf("  epoll %d", epoll_wait(ep, &out, 1, 0)), printf(", woken %d", epoll_wait(ep, &out, 1, 5000)), printf(" with %x\n", out.events);
    puts("TEST PASS pidfdthr");
}
