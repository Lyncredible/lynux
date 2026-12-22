// SO_LINGER on the last close of a TCP socket, as Linux's inet_release
// and tcp_close: with a timeout, close sends the FIN after the queued data
// and waits until it is acknowledged, for at most the timeout (also with
// O_NONBLOCK) or until a signal, and returns 0 either way; the peer still
// gets the data afterwards. A close that isn't the last, an exit, or
// lingering off don't wait. Durations in coarse buckets.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static int lfd; static struct sockaddr_in a;
static int pair(int *srv) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&a, sizeof a);
    *srv = accept(lfd, 0, 0);
    return c;
}
static void on(int s) { (void)s; }
// Fills the peer's window: returns bytes queued.
static long fill(int c) {
    int fl = fcntl(c, F_GETFL); fcntl(c, F_SETFL, fl | O_NONBLOCK);
    char b[65536]; memset(b, 'x', sizeof b); long n = 0; ssize_t r;
    // Until both sides' buffers are full: a pause adds nothing.
    for (;;) {
        long before = n;
        while ((r = write(c, b, sizeof b)) > 0) n += r;
        usleep(30000);
        while ((r = write(c, b, sizeof b)) > 0) n += r;
        if (n == before) break;
    }
    fcntl(c, F_SETFL, fl);
    return n;
}
static const char *bucket(double d) { return d < 0.3 ? "<0.3s" : d < 0.8 ? "0.3-0.8s" : d < 1.6 ? "0.8-1.6s" : d < 2.6 ? "1.6-2.6s" : ">2.6s"; }
int main(void) {
    lfd = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(lfd, (void *)&a, sizeof a); socklen_t l = sizeof a; getsockname(lfd, (void *)&a, &l); listen(lfd, 8);
    struct linger lg;
    int s, c;
    // 1. Data acked at once: close returns at once.
    c = pair(&s); lg = (struct linger){1, 2}; setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    write(c, "hi", 2); usleep(50000);
    double t = now(); int r = close(c);
    printf("acked: close %d, %s\n", r, bucket(now() - t));
    char buf[8];
    ssize_t r1 = read(s, buf, 8), r2 = read(s, buf, 8);
    printf("peer reads %zd then %zd\n", r1, r2);
    close(s);
    // 2. Peer not reading, window full: close waits the linger time.
    c = pair(&s); lg = (struct linger){1, 1}; setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    long q = fill(c);
    t = now(); r = close(c);
    printf("stuck: queued>0 %d, close %d errno %d, %s\n", q > 0, r, r ? errno : 0, bucket(now() - t));
    // The peer still gets the data and the FIN afterwards.
    long got = 0; ssize_t k; char big[65536];
    while ((k = read(s, big, sizeof big)) > 0) got += k;
    printf("peer then reads all %d, end %zd\n", got == q, k); close(s);
    // 3. Nonblocking socket waits too.
    c = pair(&s); lg = (struct linger){1, 1}; setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    fill(c); fcntl(c, F_SETFL, O_NONBLOCK);
    t = now(); r = close(c);
    printf("nonblocking: close %d, %s\n", r, bucket(now() - t)); close(s);
    // 4. A signal cuts the wait short; close still returns 0.
    c = pair(&s); lg = (struct linger){1, 2}; setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    fill(c);
    struct sigaction sa = {0}; sa.sa_handler = on; sigaction(SIGALRM, &sa, 0);
    struct itimerval it = {{0, 0}, {0, 500000}}; setitimer(ITIMER_REAL, &it, 0);
    t = now(); r = close(c); int e = errno;
    printf("signal: close %d errno %d, %s\n", r, r ? e : 0, bucket(now() - t)); close(s);
    // 5. Exit doesn't wait: the child holds the last copy and exits only
    // once the parent has closed its own (a pipe handshake).
    c = pair(&s); lg = (struct linger){1, 2}; setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    fill(c);
    int go[2];
    if (pipe(go)) { printf("pipe failed\n"); return 1; }
    pid_t p = fork();
    if (p < 0) { printf("fork failed\n"); return 1; }
    if (p == 0) {
        char x;
        close(go[1]);
        _exit(read(go[0], &x, 1) == 1 ? 0 : 1);
    }
    close(go[0]);
    t = now();
    close(c);  // not the last: the child still has it
    printf("dup close: %s\n", bucket(now() - t));
    int st = -1;
    t = now();
    int told = write(go[1], "g", 1) == 1;
    waitpid(p, &st, 0);
    printf("exit: %s, handshake %d\n", bucket(now() - t), told && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(go[1]);
    close(s);
    // 6. Linger off: no wait.
    c = pair(&s); lg = (struct linger){0, 2}; setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    fill(c); t = now(); close(c);
    printf("off: %s\n", bucket(now() - t)); close(s);
    printf("TEST PASS solinger\n");
}
