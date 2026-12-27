// TTY semantics on the serial console (run as init; harness types input).
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(void) {
    // As on Linux, init starts in session 0 and process group 0 with no
    // controlling terminal: opening /dev/console never makes it one.
    CHECK(getpid() == 1 && getsid(0) == 0 && getpgrp() == 0);
    CHECK(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
    CHECK(tcgetpgrp(0) == -1 && errno == ENOTTY);
    int fd = open("/dev/console", O_RDWR);
    CHECK(fd >= 0 && open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
    close(fd);
    // Take the console as setsid -c does.
    CHECK(setsid() == 1 && ioctl(0, TIOCSCTTY, 0) == 0);
    CHECK(tcgetpgrp(0) == 1);
    fd = open("/dev/tty", O_RDWR);
    CHECK(fd >= 0);
    close(fd);
    // Init drops signals it has no handler for, even SIGKILL, and is in
    // its process group's kill(0) targets.
    pid_t k = fork();
    if (k == 0) {
        setpgid(0, 1);
        _exit(kill(1, SIGTERM) == 0 && kill(1, SIGKILL) == 0 && kill(0, SIGHUP) == 0 ? 0 : 1);
    }
    int ks;
    CHECK(waitpid(k, &ks, 0) == k && WIFSIGNALED(ks) && WTERMSIG(ks) == SIGHUP);

    // Background process group: tcsetpgrp raises SIGTTOU even without TOSTOP.
    struct termios t;
    CHECK(tcgetattr(0, &t) == 0 && !(t.c_lflag & TOSTOP));
    int st;
    pid_t c = fork();
    if (c == 0) {
        c = fork();
        if (c == 0) {
            setpgid(0, 0);
            tcsetpgrp(0, getpgrp());
            _exit(3);
        }
        CHECK(waitpid(c, &st, WUNTRACED) == c);
        CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGTTOU);
        kill(c, SIGKILL);
        _exit(waitpid(c, &st, 0) != c);
    }
    CHECK(waitpid(c, &st, 0) == c && st == 0);
    // A group that only pid 1 could continue isn't stopped.
    c = fork();
    if (c == 0) {
        setpgid(0, 0);
        _exit(tcsetpgrp(0, getpgrp()) == -1 && errno == EIO ? 0 : 1);
    }
    CHECK(waitpid(c, &st, 0) == c && st == 0);
    CHECK(tcgetpgrp(0) == getpgrp());
    // ...but is allowed when SIGTTOU is ignored.
    c = fork();
    if (c == 0) {
        signal(SIGTTOU, SIG_IGN);
        setpgid(0, 0);
        _exit(tcsetpgrp(0, getpgrp()) == 0 ? 0 : 1);
    }
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    signal(SIGTTOU, SIG_IGN);
    CHECK(tcsetpgrp(0, getpgrp()) == 0);
    signal(SIGTTOU, SIG_DFL);

    // VMIN=4, VTIME=3: after 2 bytes arrive, the interbyte timer returns them.
    struct termios raw = t;
    raw.c_lflag &= ~(ICANON | ECHO);
    raw.c_cc[VMIN] = 4;
    raw.c_cc[VTIME] = 3;
    CHECK(tcsetattr(0, TCSANOW, &raw) == 0);
    printf("ready-vtime\n");
    fflush(stdout);
    char buf[16];
    ssize_t n = read(0, buf, sizeof buf);
    double t0 = now(), dt;
    CHECK(n == 2 && memcmp(buf, "ab", 2) == 0);
    // Input queued before read(): the interbyte timer starts at the read, not at arrival.
    printf("ready-queued\n");
    fflush(stdout);
    usleep(800000); // harness types "xy" meanwhile
    t0 = now();
    n = read(0, buf, sizeof buf);
    dt = now() - t0;
    CHECK(n == 2 && memcmp(buf, "xy", 2) == 0 && dt > 0.2 && dt < 1.0);
    // VMIN=0, VTIME=2: no input -> returns 0 after ~0.2s.
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 2;
    CHECK(tcsetattr(0, TCSANOW, &raw) == 0);
    t0 = now();
    n = read(0, buf, sizeof buf);
    dt = now() - t0;
    CHECK(n == 0 && dt > 0.15 && dt < 1.0);
    tcsetattr(0, TCSANOW, &t);
    printf("TEST PASS tty\n");
    return 0;
}
