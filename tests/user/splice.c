// splice(2) moves bytes between pipes, files and sockets.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))
static volatile sig_atomic_t caught;
static void broken(int sig) { caught = sig; }

static int avail(int fd) {
    int n;
    CHECK(ioctl(fd, FIONREAD, &n) == 0);
    return n;
}

static void expect(int fd, const char *s) {
    char buf[64];
    int n = strlen(s);
    CHECK(avail(fd) == n);
    CHECK(read(fd, buf, sizeof buf) == n && !memcmp(buf, s, n));
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    signal(SIGPIPE, broken);
    int a[2], b[2];
    CHECK(!pipe(a) && !pipe(b));
    loff_t off = 0;

    // Argument checks: flags, zero length, descriptors, offsets on pipes.
    ERR(splice(a[0], 0, b[1], 0, 1, 0x10), EINVAL);
    CHECK(splice(a[0], 0, b[1], 0, 0, 0) == 0);
    CHECK(splice(-1, 0, b[1], 0, 0, 0) == 0);
    ERR(splice(-1, 0, b[1], 0, 1, 0), EBADF);
    ERR(splice(a[0], 0, 99, 0, 1, 0), EBADF);
    ERR(splice(a[1], 0, b[1], 0, 1, 0), EBADF);
    ERR(splice(a[0], 0, b[0], 0, 1, 0), EBADF);
    ERR(splice(a[0], &off, b[1], 0, 1, 0), ESPIPE);
    ERR(splice(a[0], 0, b[1], &off, 1, 0), ESPIPE);
    ERR(splice(a[1], &off, b[1], 0, 1, 0), ESPIPE);
    ERR(splice(a[0], 0, a[1], 0, 1, 0), EINVAL);

    // Pipe to pipe consumes the source and stops at the request.
    CHECK(write(a[1], "abcdef", 6) == 6);
    CHECK(splice(a[0], 0, b[1], 0, 4, 0) == 4);
    expect(b[0], "abcd");
    CHECK(splice(a[0], 0, b[1], 0, 100, SPLICE_F_MOVE | SPLICE_F_MORE) == 2);
    expect(b[0], "ef");
    CHECK(avail(a[0]) == 0);
    ERR(splice(a[0], 0, b[1], 0, 1, SPLICE_F_NONBLOCK), EAGAIN);
    puts("pipes ok");

    // Files: explicit offsets leave the position alone, otherwise it moves.
    char path[] = "/tmp/spliceXXXXXX";
    int f = mkstemp(path);
    CHECK(f >= 0 && write(f, "0123456789", 10) == 10);
    off = 3;
    CHECK(splice(f, &off, a[1], 0, 4, 0) == 4 && off == 7);
    CHECK(lseek(f, 0, SEEK_CUR) == 10);
    expect(a[0], "3456");
    CHECK(lseek(f, 8, SEEK_SET) == 8);
    CHECK(splice(f, 0, a[1], 0, 100, 0) == 2 && lseek(f, 0, SEEK_CUR) == 10);
    expect(a[0], "89");
    CHECK(splice(f, 0, a[1], 0, 100, 0) == 0);
    off = -1;
    ERR(splice(f, &off, a[1], 0, 1, 0), EINVAL);

    CHECK(write(a[1], "XYZ", 3) == 3);
    off = 1;
    CHECK(splice(a[0], 0, f, &off, 2, 0) == 2 && off == 3);
    CHECK(lseek(f, 0, SEEK_CUR) == 10);
    CHECK(splice(a[0], 0, f, 0, 5, 0) == 1 && lseek(f, 0, SEEK_CUR) == 11);
    char buf[70000];
    CHECK(pread(f, buf, 20, 0) == 11 && !memcmp(buf, "0XY3456789Z", 11));
    ERR(splice(f, 0, f, 0, 1, 0), EINVAL);
    int ap = open(path, O_WRONLY | O_APPEND);
    CHECK(write(a[1], "q", 1) == 1);
    ERR(splice(a[0], 0, ap, 0, 1, 0), EINVAL);
    expect(a[0], "q");
    int ro = open(path, O_RDONLY);
    CHECK(write(a[1], "q", 1) == 1);
    ERR(splice(a[0], 0, ro, 0, 1, 0), EBADF);
    expect(a[0], "q");
    int d = open("/tmp", O_RDONLY | O_DIRECTORY);
    ERR(splice(d, 0, a[1], 0, 1, 0), EINVAL);
    puts("files ok");

    // A file fills at most the pipe's capacity.
    memset(buf, 'z', sizeof buf);
    CHECK(pwrite(f, buf, sizeof buf, 0) == sizeof buf);
    off = 0;
    CHECK(splice(f, &off, a[1], 0, sizeof buf, 0) == 65536 && off == 65536);
    CHECK(avail(a[0]) == 65536);
    off = 0;
    ERR(splice(f, &off, a[1], 0, 1, SPLICE_F_NONBLOCK), EAGAIN);
    CHECK(fcntl(a[1], F_SETFL, O_NONBLOCK) == 0);
    ERR(splice(f, &off, a[1], 0, 1, 0), EAGAIN);
    ERR(splice(b[0], 0, a[1], 0, 1, 0), EAGAIN);
    CHECK(fcntl(a[1], F_SETFL, 0) == 0);
    // Empty nonblocking source pipe.
    CHECK(fcntl(b[0], F_SETFL, O_NONBLOCK) == 0);
    ERR(splice(b[0], 0, f, 0, 1, 0), EAGAIN);
    CHECK(fcntl(b[0], F_SETFL, 0) == 0);
    CHECK(read(a[0], buf, sizeof buf) == 65536);
    puts("capacity ok");

    // Sockets on either side.
    int s[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
    CHECK(write(a[1], "sock", 4) == 4);
    CHECK(splice(a[0], 0, s[0], 0, 10, 0) == 4);
    CHECK(read(s[1], buf, 10) == 4 && !memcmp(buf, "sock", 4));
    CHECK(write(s[1], "back", 4) == 4);
    CHECK(splice(s[0], 0, a[1], 0, 10, 0) == 4);
    expect(a[0], "back");
    ERR(splice(s[0], 0, a[1], 0, 10, SPLICE_F_NONBLOCK), EAGAIN);
    off = 0;
    ERR(splice(s[0], &off, a[1], 0, 1, 0), EINVAL);
    CHECK(write(a[1], "s", 1) == 1);
    ERR(splice(a[0], 0, s[0], &off, 1, 0), EINVAL);
    expect(a[0], "s");
    puts("sockets ok");

    // EOF and broken pipes.
    close(a[1]);
    CHECK(splice(a[0], 0, b[1], 0, 10, 0) == 0);
    CHECK(splice(a[0], 0, f, 0, 10, 0) == 0);
    close(b[0]);
    caught = 0;
    off = 0;
    ERR(splice(f, &off, b[1], 0, 1, 0), EPIPE);
    CHECK(caught == SIGPIPE && off == 0);
    caught = 0;
    ERR(splice(a[0], 0, b[1], 0, 1, 0), EPIPE);
    CHECK(caught == SIGPIPE);
    unlink(path);
    puts("TEST PASS splice");
    return 0;
}
