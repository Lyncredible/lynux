// tee(2) duplicates bytes without consuming the source pipe.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))
static volatile sig_atomic_t caught;
static void broken(int sig) { caught = sig; }

static void expect(int fd, const char *s) {
    char buf[64];
    int n;
    CHECK(ioctl(fd, FIONREAD, &n) == 0 && n == (int)strlen(s));
    CHECK(read(fd, buf, sizeof buf) == n && !memcmp(buf, s, n));
}

// Each side leaves one byte in its destination so the opposite direction
// can always make progress. Exercise both lock orders on an SMP guest.
static void repeat(int src, int dst[2]) {
    for (int i = 0; i < 1000; i++) {
        char ch;
        CHECK(tee(src, dst[1], 1, 0) == 1);
        CHECK(read(dst[0], &ch, 1) == 1 && ch == 'x');
    }
}

static void opposite(void) {
    int a[2], b[2], st;
    CHECK(!pipe(a) && !pipe(b));
    CHECK(write(a[1], "x", 1) == 1 && write(b[1], "x", 1) == 1);
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        repeat(a[0], b);
        _exit(0);
    }
    repeat(b[0], a);
    CHECK(waitpid(pid, &st, 0) == pid && st == 0);
    expect(a[0], "x");
    expect(b[0], "x");
}

int main(void) {
    alarm(15);
    int a[2], b[2];
    CHECK(!pipe(a) && !pipe(b));
    int f = open("/tmp/regular", O_RDWR|O_CREAT, 0600);
    CHECK(f >= 0);
    CHECK(tee(-1, -1, 0, 0) == 0);
    ERR(tee(-1, -1, 0, 16), EINVAL);
    ERR(tee(-1, b[1], 1, 0), EBADF);
    ERR(tee(a[1], b[1], 1, 0), EBADF);
    ERR(tee(a[0], b[0], 1, 0), EBADF);
    ERR(tee(a[0], a[1], 1, 0), EINVAL);
    ERR(tee(f, b[1], 1, 0), EINVAL);
    ERR(tee(a[0], f, 1, 0), EINVAL);
    ERR(tee(a[0], b[1], 7, SPLICE_F_NONBLOCK), EAGAIN);
    CHECK(fcntl(b[1], F_SETFL, O_NONBLOCK) == 0);
    ERR(tee(a[0], b[1], 7, 0), EAGAIN);
    CHECK(fcntl(b[1], F_SETFL, 0) == 0);
    CHECK(write(a[1], "abcdef", 6) == 6);
    CHECK(write(b[1], "X", 1) == 1);
    CHECK(tee(a[0], b[1], 3, SPLICE_F_MOVE|SPLICE_F_NONBLOCK|SPLICE_F_MORE|SPLICE_F_GIFT) == 3);
    CHECK(tee(a[0], b[1], 10, 0) == 6);
    struct pollfd p = {b[0], POLLIN, 0};
    CHECK(poll(&p, 1, 0) == 1 && (p.revents & POLLIN));
    expect(b[0], "Xabcabcdef");
    expect(a[0], "abcdef");

    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        close(a[0]);
        usleep(30000);
        _exit(write(a[1], "wake", 4) == 4 ? 0 : 1);
    }
    close(a[1]);
    CHECK(tee(a[0], b[1], 8, 0) == 4);
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && st == 0);
    expect(b[0], "wake");
    expect(a[0], "wake");
    CHECK(tee(a[0], b[1], 1, 0) == 0);

    int c[2];
    CHECK(!pipe2(c, O_NONBLOCK));
    ERR(tee(c[0], b[1], 1, 0), EAGAIN);
    CHECK(write(c[1], "hold", 4) == 4);
    CHECK(fcntl(b[1], F_SETFL, O_NONBLOCK) == 0);
    char page[4096] = {0};
    while (write(b[1], page, sizeof page) == sizeof page) {}
    CHECK(errno == EAGAIN);
    ERR(tee(c[0], b[1], 4, 0), EAGAIN);
    close(b[0]);
    signal(SIGPIPE, broken);
    ERR(tee(c[0], b[1], 4, 0), EPIPE);
    CHECK(caught == SIGPIPE);
    expect(c[0], "hold");
    opposite();
    puts("TEST PASS pipetee");
}
