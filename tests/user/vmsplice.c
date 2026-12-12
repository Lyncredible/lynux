// vmsplice(2) moves user memory into a pipe and pipe data out to memory.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))
static volatile sig_atomic_t caught;
static void on(int sig) { caught = sig; }
static char big[65536] __attribute__((aligned(4096)));

static int avail(int fd) {
    int n;
    CHECK(ioctl(fd, FIONREAD, &n) == 0);
    return n;
}

// Run `call` with a one-second alarm that interrupts without restarting.
#define TIMED(call) ({ alarm(1); long r_ = (call); alarm(0); r_; })

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    struct sigaction sa = {0};
    sa.sa_handler = on;
    sigaction(SIGALRM, &sa, 0);
    sigaction(SIGPIPE, &sa, 0);
    int p[2], s[2];
    CHECK(!pipe(p) && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
    struct iovec v = {big, 1};

    // Flags come first, then the descriptor, then the vector.
    ERR(vmsplice(-1, &v, 1, 0x10), EINVAL);
    ERR(vmsplice(-1, &v, 1, 0), EBADF);
    ERR(vmsplice(p[1], &v, 1025, 0), EINVAL);
    ERR(vmsplice(p[1], (void *)8, 1, 0), EFAULT);
    CHECK(vmsplice(p[1], &v, 0, 0) == 0);
    CHECK(vmsplice(s[0], &v, 0, 0) == 0);
    ERR(vmsplice(s[0], &v, 1, 0), EBADF);
    int d = open("/", O_RDONLY | O_DIRECTORY);
    ERR(vmsplice(d, &v, 1, 0), EBADF);
    struct iovec bad = {(void *)8, 4};
    ERR(vmsplice(p[1], &bad, 1, 0), EFAULT);
    CHECK(avail(p[0]) == 0);
    puts("args ok");

    // Gather into the pipe, stopping at a fault; scatter back out.
    struct iovec two[3] = {{"ab", 2}, {"cde", 3}, {(void *)8, 4}};
    CHECK(vmsplice(p[1], two, 3, 0) == 5 && avail(p[0]) == 5);
    char x[2], y[8];
    struct iovec out[2] = {{x, 2}, {y, 8}};
    CHECK(vmsplice(p[0], out, 2, 0) == 5);
    CHECK(!memcmp(x, "ab", 2) && !memcmp(y, "cde", 3) && avail(p[0]) == 0);
    CHECK(write(p[1], "xyz", 3) == 3);
    struct iovec part[2] = {{x, 1}, {(void *)8, 4}};
    ERR(vmsplice(p[0], part, 2, 0), EFAULT);
    CHECK(avail(p[0]) == 3);
    struct iovec one = {y, 2};
    CHECK(vmsplice(p[0], &one, 1, 0) == 2 && !memcmp(y, "xy", 2) && avail(p[0]) == 1);
    CHECK(read(p[0], y, 1) == 1 && y[0] == 'z');
    puts("data ok");

    // O_NONBLOCK is ignored; only SPLICE_F_NONBLOCK avoids blocking.
    CHECK(fcntl(p[0], F_SETFL, O_NONBLOCK) == 0 && fcntl(p[1], F_SETFL, O_NONBLOCK) == 0);
    caught = 0;
    ERR(TIMED(vmsplice(p[0], &one, 1, 0)), EINTR);
    CHECK(caught == SIGALRM);
    ERR(vmsplice(p[0], &one, 1, SPLICE_F_NONBLOCK), EAGAIN);
    memset(big, 'b', sizeof big);
    v.iov_len = sizeof big;
    CHECK(vmsplice(p[1], &v, 1, 0) == sizeof big && avail(p[0]) == sizeof big);
    v.iov_len = 1;
    caught = 0;
    ERR(TIMED(vmsplice(p[1], &v, 1, 0)), EINTR);
    CHECK(caught == SIGALRM);
    ERR(vmsplice(p[1], &v, 1, SPLICE_F_NONBLOCK), EAGAIN);
    CHECK(read(p[0], big, sizeof big) == sizeof big);
    puts("blocking ok");

    // EOF and broken pipes.
    close(p[1]);
    CHECK(vmsplice(p[0], &one, 1, 0) == 0);
    int q[2];
    CHECK(!pipe(q));
    close(q[0]);
    caught = 0;
    ERR(vmsplice(q[1], &v, 1, 0), EPIPE);
    CHECK(caught == SIGPIPE);
    puts("TEST PASS vmsplice");
    return 0;
}
