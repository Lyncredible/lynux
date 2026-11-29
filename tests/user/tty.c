// TTY semantics on the serial console (run as init; harness types input).
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    // Background process group: tcsetpgrp raises SIGTTOU even without TOSTOP.
    struct termios t;
    CHECK(tcgetattr(0, &t) == 0 && !(t.c_lflag & TOSTOP));
    pid_t c = fork();
    if (c == 0) {
        setpgid(0, 0);
        tcsetpgrp(0, getpgrp());
        _exit(3);
    }
    int st;
    CHECK(waitpid(c, &st, WUNTRACED) == c);
    CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGTTOU);
    kill(c, SIGKILL);
    waitpid(c, &st, 0);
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
