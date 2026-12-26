#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
// Blocking writes to either end of a terminal, more than there is room for.
enum { N = 300000 };
static char buf[N];
static int mx, sl;
static void nothing(int s) { (void)s; }
static void terminal(void) {
    mx = posix_openpt(O_RDWR | O_NOCTTY), grantpt(mx), unlockpt(mx), sl = open(ptsname(mx), O_RDWR | O_NOCTTY);
    struct termios t;
    tcgetattr(sl, &t), cfmakeraw(&t), tcsetattr(sl, TCSANOW, &t);
}
static void say(const char *what, long n, int e) {
    if (n < 0) printf("  %s: %s\n", what, strerror(e));
    else printf("  %s: %s\n", what, n == N ? "all" : n ? "a part" : "0");
}
// Reads all of it, slowly.
static pid_t reader(int fd, int size, int most) {
    pid_t p = fork();
    if (p) return p;
    static char b[70000];
    long n = 0;
    int k;
    struct pollfd f = {fd, POLLIN};
    close(fd == mx ? sl : mx);
    while (n < most && poll(&f, 1, 1500) == 1 && (k = read(fd, b, size)) > 0)
        n += k, usleep(500);
    printf("  read %s\n", n == N ? "all" : "a part"), _exit(0);
}
int main(void) {
    int w;
    setvbuf(stdout, 0, _IOLBF, 0), memset(buf, 'x', N), signal(SIGHUP, SIG_IGN), signal(SIGPIPE, SIG_IGN), alarm(50);
    for (int k = 0; k < 2; k++) {
        printf("case: %s\n", k ? "the slave writes" : "the master writes");
        for (int size = 700; size < 70000; size *= 9) {
            terminal();
            int to = k ? sl : mx, from = k ? mx : sl;
            pid_t p = reader(from, size, N);
            long n = write(to, buf, N);
            int e = errno;
            waitpid(p, &w, 0), say("write", n, e), close(mx), close(sl);
        }
        terminal();
        int to = k ? sl : mx, from = k ? mx : sl;
        pid_t p = reader(from, 7000, N);
        struct iovec v[3] = {{buf, 100000}, {buf, 100000}, {buf, 100000}};
        long n = writev(to, v, 3);
        int e = errno;
        waitpid(p, &w, 0), say("writev", n, e), close(mx), close(sl);
        for (int flags = 0; flags < 2; flags++) {
            terminal(), to = k ? sl : mx;
            struct sigaction a = {.sa_handler = nothing, .sa_flags = flags ? SA_RESTART : 0};
            sigaction(SIGUSR1, &a, 0);
            pid_t me = getpid(), c = fork();
            if (!c) usleep(200000), kill(me, SIGUSR1), _exit(0);
            n = write(to, buf, N), e = errno, say(flags ? "a signal, SA_RESTART" : "a signal", n, e), waitpid(c, &w, 0);
            fcntl(to, F_SETFL, O_NONBLOCK), usleep(20000);
            while (write(to, buf, 1000) > 0) usleep(1000);
            n = write(to, buf, N), e = errno, say("nonblocking, full", n, e), close(mx), close(sl);
        }
        terminal(), to = k ? sl : mx;
        pid_t c = fork();
        if (!c) usleep(200000), _exit(0);
        close(k ? mx : sl);
        struct sigaction a = {.sa_handler = nothing};
        sigaction(SIGALRM, &a, 0), alarm(2);
        n = write(to, buf, N), e = errno, say("the other end closes", n, e), printf("  %s\n", alarm(2) ? "at once" : "only by a signal");
        n = write(to, buf, 5), e = errno, printf("  after: %ld %s\n", n, n < 0 ? strerror(e) : ""), waitpid(c, &w, 0), close(to), signal(SIGALRM, SIG_DFL), alarm(30);
    }
    puts("case: no slave was opened yet"), mx = posix_openpt(O_RDWR | O_NOCTTY);
    long n = write(mx, buf, 5);
    int e = errno;
    printf("  write: %ld %s\n", n, n < 0 ? strerror(e) : ""), unlockpt(mx), sl = open(ptsname(mx), O_RDWR | O_NOCTTY), ioctl(sl, FIONREAD, &w), printf("  then opened: %d to read\n", w);
    puts("TEST PASS ptywrite");
}
