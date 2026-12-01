// Queued signals with siginfo: kill/tgkill sender details, real-time
// signals queue every instance in order with si_value (sigqueue,
// pthread_sigqueue), standard ones coalesce, RLIMIT_SIGPENDING, and the
// details through sigwaitinfo and signalfd.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); \
            fails++;                                                              \
        }                                                                         \
    } while (0)

static siginfo_t got[16];
static volatile int ngot;

static void h(int sig, siginfo_t *si, void *uc) {
    (void)sig, (void)uc;
    if (ngot < 16) got[ngot++] = *si;
}

static void block(int sig, int how) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, sig);
    sigprocmask(how, &s, 0);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    struct sigaction sa = {0};
    sa.sa_sigaction = h;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    sigaction(SIGUSR2, &sa, 0);
    sigaction(SIGRTMIN, &sa, 0);
    sigaction(SIGRTMIN + 1, &sa, 0);
    pid_t me = getpid();

    // kill: SI_USER with the sender's pid and uid.
    CHECK(kill(me, SIGUSR1) == 0);
    CHECK(ngot == 1 && got[0].si_signo == SIGUSR1 && got[0].si_code == SI_USER &&
          got[0].si_pid == me && got[0].si_uid == getuid());
    // From a child: its pid.
    ngot = 0;
    block(SIGUSR1, SIG_BLOCK);
    pid_t c = fork();
    if (c == 0) {
        kill(getppid(), SIGUSR1);
        _exit(0);
    }
    waitpid(c, 0, 0);
    block(SIGUSR1, SIG_UNBLOCK);
    CHECK(ngot == 1 && got[0].si_pid == c && got[0].si_code == SI_USER);
    // tgkill: SI_TKILL.
    ngot = 0;
    CHECK(syscall(SYS_tgkill, me, gettid(), SIGUSR2) == 0);
    CHECK(ngot == 1 && got[0].si_code == SI_TKILL && got[0].si_pid == me);
    puts("sender ok");

    // Real-time signals queue each instance with its value, lowest signal
    // first; a standard signal sent twice while blocked arrives once.
    ngot = 0;
    sigset_t all;
    sigemptyset(&all);
    sigaddset(&all, SIGRTMIN);
    sigaddset(&all, SIGRTMIN + 1);
    sigaddset(&all, SIGUSR2);
    sigprocmask(SIG_BLOCK, &all, 0);
    for (int i = 1; i <= 3; i++) CHECK(sigqueue(me, SIGRTMIN + 1, (union sigval){.sival_int = 10 + i}) == 0);
    for (int i = 1; i <= 2; i++) CHECK(sigqueue(me, SIGRTMIN, (union sigval){.sival_int = i}) == 0);
    CHECK(kill(me, SIGUSR2) == 0 && kill(me, SIGUSR2) == 0);
    sigprocmask(SIG_UNBLOCK, &all, 0);
    CHECK(ngot == 6);
    // Handlers may nest (Linux), so check per-signal order and counts.
    int usr2 = 0, last0 = 0, last1 = 10, n0 = 0, n1 = 0;
    for (int i = 0; i < ngot; i++) {
        siginfo_t *g = &got[i];
        if (g->si_signo == SIGUSR2) {
            usr2++;
            continue;
        }
        CHECK(g->si_code == SI_QUEUE && g->si_pid == me);
        if (g->si_signo == SIGRTMIN) { CHECK(g->si_value.sival_int == ++last0); n0++; }
        if (g->si_signo == SIGRTMIN + 1) { CHECK(g->si_value.sival_int == ++last1); n1++; }
    }
    CHECK(usr2 == 1 && n0 == 2 && n1 == 3);
    // pthread_sigqueue (rt_tgsigqueueinfo).
    ngot = 0;
    CHECK(pthread_sigqueue(pthread_self(), SIGRTMIN, (union sigval){.sival_int = 77}) == 0);
    CHECK(ngot == 1 && got[0].si_code == SI_QUEUE && got[0].si_value.sival_int == 77);
    puts("queue ok");

    // sigwaitinfo and signalfd see the details.
    sigprocmask(SIG_BLOCK, &all, 0);
    CHECK(sigqueue(me, SIGRTMIN, (union sigval){.sival_int = 5}) == 0);
    siginfo_t si;
    CHECK(sigwaitinfo(&all, &si) == SIGRTMIN && si.si_code == SI_QUEUE && si.si_value.sival_int == 5 &&
          si.si_pid == me);
    int sfd = signalfd(-1, &all, 0);
    CHECK(sigqueue(me, SIGRTMIN + 1, (union sigval){.sival_int = 6}) == 0);
    CHECK(sigqueue(me, SIGRTMIN + 1, (union sigval){.sival_int = 7}) == 0);
    CHECK(kill(me, SIGUSR2) == 0);
    struct signalfd_siginfo ss[4];
    CHECK(read(sfd, ss, sizeof ss) == 3 * (int)sizeof ss[0]);
    CHECK(ss[0].ssi_signo == SIGUSR2 && ss[0].ssi_code == SI_USER && ss[0].ssi_pid == (unsigned)me);
    CHECK(ss[1].ssi_signo == (unsigned)SIGRTMIN + 1 && ss[1].ssi_code == SI_QUEUE && ss[1].ssi_int == 6);
    CHECK(ss[2].ssi_int == 7 && ss[2].ssi_pid == (unsigned)me && ss[2].ssi_uid == getuid());
    close(sfd);
    puts("wait ok");

    // rt_sigqueueinfo: kernel-like codes only toward oneself; the caller's
    // fields are kept as given.
    siginfo_t q;
    memset(&q, 0, sizeof q);
    q.si_signo = SIGRTMIN;
    q.si_code = SI_QUEUE;
    q.si_pid = 4242;
    q.si_uid = 7;
    q.si_value.sival_int = 99;
    CHECK(syscall(SYS_rt_sigqueueinfo, me, SIGRTMIN, &q) == 0);
    CHECK(sigwaitinfo(&all, &si) == SIGRTMIN && si.si_pid == 4242 && si.si_uid == 7 && si.si_value.sival_int == 99);
    c = fork();
    if (c == 0) {
        pause();
        _exit(0);
    }
    q.si_code = SI_USER;
    CHECK(syscall(SYS_rt_sigqueueinfo, c, SIGRTMIN, &q) == -1 && errno == EPERM);
    q.si_code = SI_TKILL;
    CHECK(syscall(SYS_rt_tgsigqueueinfo, c, c, SIGRTMIN, &q) == -1 && errno == EPERM);
    CHECK(syscall(SYS_rt_sigqueueinfo, me, SIGRTMIN, &q) == 0);
    CHECK(sigwaitinfo(&all, &si) == SIGRTMIN && si.si_pid == 4242);
    q.si_code = SI_QUEUE;
    CHECK(syscall(SYS_rt_tgsigqueueinfo, c, me, SIGRTMIN, &q) == -1 && errno == ESRCH);
    CHECK(syscall(SYS_rt_sigqueueinfo, c, 65, &q) == -1 && errno == EINVAL);
    kill(c, SIGKILL);
    waitpid(c, 0, 0);
    puts("sigqueueinfo ok");

    // RLIMIT_SIGPENDING: real-time signals past it fail with EAGAIN.
    struct rlimit rl = {2, 2};
    CHECK(setrlimit(RLIMIT_SIGPENDING, &rl) == 0);
    CHECK(sigqueue(me, SIGRTMIN, (union sigval){1}) == 0);
    CHECK(sigqueue(me, SIGRTMIN, (union sigval){2}) == 0);
    CHECK(sigqueue(me, SIGRTMIN, (union sigval){3}) == -1 && errno == EAGAIN);
    // kill still delivers past it (without details), as do standard signals.
    CHECK(kill(me, SIGRTMIN + 1) == 0);
    CHECK(kill(me, SIGUSR2) == 0);
    CHECK(sigwaitinfo(&all, &si) == SIGUSR2 && si.si_code == SI_USER && si.si_pid == me);
    CHECK(sigwaitinfo(&all, &si) == SIGRTMIN && si.si_value.sival_int == 1);
    CHECK(sigwaitinfo(&all, &si) == SIGRTMIN && si.si_value.sival_int == 2);
    CHECK(sigwaitinfo(&all, &si) == SIGRTMIN + 1);
    struct timespec z = {0, 0};
    CHECK(sigtimedwait(&all, &si, &z) == -1 && errno == EAGAIN);
    // The recipient's limit counts, not the sender's (ours is 2, queue empty).
    int ready[2], go[2], ws;
    CHECK(pipe(ready) == 0 && pipe(go) == 0);
    c = fork();
    if (c == 0) {
        // Receiver: limit 0, the signal blocked (inherited mask).
        struct rlimit z0 = {0, 0};
        setrlimit(RLIMIT_SIGPENDING, &z0);
        write(ready[1], "r", 1);
        char x;
        read(go[0], &x, 1);
        _exit(0);
    }
    char x;
    CHECK(read(ready[0], &x, 1) == 1);
    CHECK(sigqueue(c, SIGRTMIN, (union sigval){1}) == -1 && errno == EAGAIN);
    CHECK(write(go[1], "g", 1) == 1);
    waitpid(c, 0, 0);
    c = fork();
    if (c == 0) {
        // Sender with limit 0 to a parent with room.
        struct rlimit z0 = {0, 0};
        setrlimit(RLIMIT_SIGPENDING, &z0);
        _exit(sigqueue(getppid(), SIGRTMIN, (union sigval){9}) == 0 ? 0 : 1);
    }
    CHECK(waitpid(c, &ws, 0) == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    CHECK(sigwaitinfo(&all, &si) == SIGRTMIN && si.si_value.sival_int == 9 && si.si_pid == c);
    puts("limit ok");

    if (!fails) puts("TEST PASS siginfo");
    return fails != 0;
}
