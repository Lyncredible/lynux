// Changes that epoll must hear of, entries deleted or disarmed while they
// happen, and how deep epoll files may watch each other.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int ep;
static char buf[1 << 20];
static int add(int e, int fd, unsigned ev, unsigned d) { return epoll_ctl(e, EPOLL_CTL_ADD, fd, &(struct epoll_event){ev, {.u32 = d}}) ? errno : 0; }
static void mod(int fd, unsigned ev, unsigned d) { epoll_ctl(ep, EPOLL_CTL_MOD, fd, &(struct epoll_event){ev, {.u32 = d}}); }
static void take(const char *what) {
    struct epoll_event e[8];
    usleep(3000);
    int n = epoll_wait(ep, e, 8, 0);
    printf("  %s:", what);
    for (int i = 0; i < n; i++)
        printf(" %d/%x", e[i].data.u32, e[i].events);
    puts("");
}
static int mx, sl;
static void terminal(int raw) {
    mx = posix_openpt(O_RDWR | O_NOCTTY), grantpt(mx), unlockpt(mx), sl = open(ptsname(mx), O_RDWR | O_NOCTTY);
    struct termios t;
    tcgetattr(sl, &t);
    if (raw)
        cfmakeraw(&t);
    tcsetattr(sl, TCSANOW, &t);
}
static void full(void) {
    fcntl(mx, F_SETFL, O_NONBLOCK);
    for (int i = 0; i < 200 && write(mx, buf, 1000) > 0; i++)
        usleep(100);
    usleep(20000);
    while (write(mx, buf, 1000) > 0)
        usleep(1000);
}
// Races.
static int fd1, stop, handled, twice, got;
static void *writer(void *x) {
    while (!__atomic_load_n(&stop, __ATOMIC_SEQ_CST))
        eventfd_write(fd1, 1);
    return x;
}
static void *once(void *x) {
    struct epoll_event e;
    while (!__atomic_load_n(&stop, __ATOMIC_SEQ_CST))
        if (epoll_wait(ep, &e, 1, 100) == 1) {
            if (__atomic_add_fetch(&handled, 1, __ATOMIC_SEQ_CST) > 1)
                twice++;
            __atomic_add_fetch(&got, 1, __ATOMIC_SEQ_CST);
            read(fd1, &(long){0}, 8);
            __atomic_sub_fetch(&handled, 1, __ATOMIC_SEQ_CST), mod(fd1, EPOLLIN | EPOLLONESHOT, 1);
        }
    return x;
}
static void *gettimes(void *x) {
    struct itimerspec i;
    while (!__atomic_load_n(&stop, __ATOMIC_SEQ_CST))
        timerfd_gettime(fd1, &i);
    return x;
}
int main(void) {
    pthread_t th[5];
    struct epoll_event e;
    setvbuf(stdout, 0, _IONBF, 0), alarm(50), signal(SIGPIPE, SIG_IGN), memset(buf, 'x', sizeof buf);
    puts("case: a long write to a terminal that is read by epoll");
    terminal(1), ep = epoll_create1(0), add(ep, sl, EPOLLIN, 1);
    pid_t c = fork();
    if (!c) {
        long n = 0;
        while (n < 200000 && epoll_wait(ep, &e, 1, 3000) == 1)
            n += read(sl, buf, 65536);
        printf("  %ld read\n", n), _exit(0);
    }
    usleep(50000), signal(SIGALRM, SIG_DFL);
    if (!(c = fork()))
        alarm(8), _exit(write(mx, buf, 200000) != 200000);
    int ws;
    waitpid(c, &ws, 0), usleep(100000), printf("  written: %x\n", ws);
    while (wait(0) > 0)
        ;
    close(ep), close(mx), close(sl);
    puts("case: room in a terminal");
    for (int k = 0; k < 5; k++) {
        const char *n[] = {"tcflush", "tcflush, both", "TCSAFLUSH", "^C", "read"};
        struct termios t;
        terminal(k != 3), ep = epoll_create1(0), printf(" %s\n", n[k]);
        if (k == 3)
            tcgetattr(sl, &t), t.c_lflag &= ~(ICANON | ECHO), tcsetattr(sl, TCSANOW, &t);
        full(), add(ep, mx, EPOLLOUT, 1), take("full");
        k == 0 ? tcflush(sl, TCIFLUSH) : k == 1 ? tcflush(sl, TCIOFLUSH) : k == 2 ? (tcgetattr(sl, &t), tcsetattr(sl, TCSAFLUSH, &t)) : k == 3 ? 0 : (int)read(sl, buf, 65536);
        k == 3 ? 0 : take("after");
        close(ep), close(mx), close(sl);
    }
    terminal(1), ep = epoll_create1(0), add(ep, mx, EPOLLOUT, 1), take("open"), tcflow(mx, TCOOFF), take("TCOOFF"), tcflow(mx, TCOON), take("TCOON"), close(ep), close(mx), close(sl);
    puts("case: another peer");
    for (int k = 0; k < 3; k++) {
        const char *n[] = {"level", "edge", "none, level"};
        struct sockaddr_un un = {AF_UNIX, "\0epollwake1"}, un2 = {AF_UNIX, "\0epollwake2"};
        int r1 = socket(AF_UNIX, SOCK_DGRAM, 0), r2 = socket(AF_UNIX, SOCK_DGRAM, 0), w = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        printf(" %s\n", n[k]), bind(r1, (void *)&un, sizeof un), bind(r2, (void *)&un2, sizeof un2), connect(w, (void *)&un, sizeof un);
        while (send(w, "x", 1, 0) == 1)
            ;
        ep = epoll_create1(0), add(ep, w, EPOLLOUT | (k == 1 ? EPOLLET : 0), 1), take("full");
        k == 2 ? connect(w, &(struct sockaddr){AF_UNSPEC}, sizeof(struct sockaddr)) : connect(w, (void *)&un2, sizeof un2), take("connected"), take("again"), close(r1), close(r2), close(w), close(ep);
    }
    puts("case: timerfd_gettime meanwhile");
    int late = 0;
    fd1 = timerfd_create(CLOCK_MONOTONIC, 0), ep = epoll_create1(0), add(ep, fd1, EPOLLIN | EPOLLET, 1), pthread_create(th, 0, gettimes, 0);
    for (int i = 0; i < 300; i++)
        timerfd_settime(fd1, 0, &(struct itimerspec){{0, i & 1 ? 50000000 : 0}, {0, 3000000}}, 0), late += epoll_wait(ep, &e, 1, 1000) != 1;
    stop = 1, pthread_join(th[0], 0), stop = 0, printf("  %d late\n", late), close(fd1), close(ep);
    puts("case: deleted while it changes");
    int ghosts = 0;
    fd1 = eventfd(0, 0), ep = epoll_create1(0), eventfd_write(fd1, 1), pthread_create(th, 0, writer, 0);
    for (int i = 0; i < 100000; i++)
        add(ep, fd1, EPOLLIN, 1), epoll_ctl(ep, EPOLL_CTL_DEL, fd1, 0), ghosts += epoll_wait(ep, &e, 1, 0) != 0;
    stop = 1, pthread_join(th[0], 0), stop = 0, printf("  %d told\n", ghosts), close(ep);
    puts("case: ONESHOT, four that wait");
    ep = epoll_create1(0), add(ep, fd1, EPOLLIN | EPOLLONESHOT, 1);
    for (int i = 0; i < 5; i++)
        pthread_create(&th[i], 0, i ? once : writer, 0);
    usleep(1500000), stop = 1;
    for (int i = 0; i < 5; i++)
        pthread_join(th[i], 0);
    printf("  %s, %d at once\n", got > 1000 ? "many" : "few", twice), close(ep);
    puts("case: nested from the top");
    int es[1000], n = 0, r;
    es[0] = epoll_create1(0);
    for (int i = 1; i < 1000; i++) {
        es[i] = epoll_create1(0);
        if ((r = add(es[i - 1], es[i], EPOLLIN, 1))) {
            printf("  %d: %d\n", i, r);
            break;
        }
        n = i;
    }
    printf("  %d deep\n", n), printf("  a file: %d, once more: %d\n", add(es[n], fd1, EPOLLIN, 1), add(es[n + 1], fd1, EPOLLIN, 1));
    ep = es[0], take("told");
    for (int i = 0; i <= n + 1; i++)
        close(es[i]);
    puts("case: nested from the bottom");
    es[0] = epoll_create1(0), add(es[0], fd1, EPOLLIN, 1);
    for (int i = 1; i < 10; i++)
        if (es[i] = epoll_create1(0), n = i, (r = add(es[i], es[i - 1], EPOLLIN, 1))) {
            printf("  %d: %d\n", i, r);
            break;
        }
    for (int i = 0; i <= n; i++)
        close(es[i]);
    puts("case: joined, and loops");
    for (int i = 0; i < 8; i++)
        es[i] = epoll_create1(0);
    static const char pairs[][2] = {{0, 1}, {1, 2}, {2, 0}, {4, 5}, {5, 6}, {2, 4}, {0, 0}, {2, 5}, {6, 7}, {3, 0}, {1, 1}, {6, 1}};
    for (unsigned i = 0; i < sizeof pairs / 2; i++)
        printf("  %d watches %d: %d\n", pairs[i][0], pairs[i][1], add(es[(int)pairs[i][0]], es[(int)pairs[i][1]], EPOLLIN, 1));
    for (int i = 0; i < 8; i++)
        close(es[i]);
    puts("case: many paths");
    for (int d = 1; d < 5; d++) {
        for (int i = 0; i <= d; i++)
            es[i] = epoll_create1(0);
        add(es[0], fd1, EPOLLIN, 1);
        for (int i = 1; i < d; i++)
            add(es[i], es[i - 1], EPOLLIN, 1);
        int k = 0;
        for (r = 0; k < 900 && !r; k += !r) {
            int x = dup(es[d - 1]);
            r = add(es[d], x, EPOLLIN, 1);
        }
        printf("  %d deep: %d, %d\n", d, k, r), closefrom(es[0]);
        fd1 = eventfd(1, 0);
    }
    puts("TEST PASS epollwake");
}
