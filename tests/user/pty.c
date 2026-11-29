// Pseudo-terminals: openpty/forkpty, line discipline, job control, hangup.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <utmp.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

// Read from the master until `want` appears (or timeout); returns collected bytes.
static char got[8192];
static int expect(int m, const char *want) {
    size_t n = 0;
    got[0] = 0;
    for (int i = 0; i < 100; i++) {
        struct pollfd p = {m, POLLIN, 0};
        if (poll(&p, 1, 100) == 1 && (p.revents & POLLIN)) {
            ssize_t r = read(m, got + n, sizeof got - 1 - n);
            if (r <= 0) break;
            n += r;
            got[n] = 0;
            if (strstr(got, want)) return 1;
        }
    }
    printf("expected [%s], got [%s]\n", want, got);
    return 0;
}

static void drain(int m) {
    char b[256];
    struct pollfd p = {m, POLLIN, 0};
    while (poll(&p, 1, 200) == 1 && (p.revents & POLLIN) && read(m, b, sizeof b) > 0) {}
}

static void t_basic(void) {
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(m >= 0 && grantpt(m) == 0 && unlockpt(m) == 0);
    char *name = ptsname(m);
    CHECK(name && strncmp(name, "/dev/pts/", 9) == 0);
    struct stat st;
    CHECK(stat(name, &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 136);
    int s = open(name, O_RDWR | O_NOCTTY);
    CHECK(s >= 0 && isatty(s) && !isatty(-1));
    CHECK(ttyname(s) && strcmp(ttyname(s), name) == 0);
    // Canonical input: master writes, slave reads a line; echo goes to master with ONLCR.
    CHECK(write(m, "hello\n", 6) == 6);
    char b[64];
    CHECK(read(s, b, sizeof b) == 6 && memcmp(b, "hello\n", 6) == 0);
    CHECK(expect(m, "hello\r\n"));
    // Slave output with OPOST/ONLCR.
    CHECK(write(s, "out\n", 4) == 4);
    CHECK(expect(m, "out\r\n"));
    // Erase and kill in canonical mode.
    CHECK(write(m, "abx\x7f" "c\n", 6) == 6);
    CHECK(read(s, b, sizeof b) == 4 && memcmp(b, "abc\n", 4) == 0);
    CHECK(write(m, "zzz\x15ok\n", 7) == 7);
    CHECK(read(s, b, sizeof b) == 3 && memcmp(b, "ok\n", 3) == 0);
    drain(m); // echoes
    // VEOF.
    CHECK(write(m, "\x04", 1) == 1 && read(s, b, sizeof b) == 0);
    // Raw mode.
    struct termios t;
    CHECK(tcgetattr(s, &t) == 0);
    cfmakeraw(&t);
    CHECK(tcsetattr(s, TCSANOW, &t) == 0);
    CHECK(write(m, "\x03q", 2) == 2 && read(s, b, sizeof b) == 2 && b[0] == 3);
    CHECK(write(s, "a\nb", 3) == 3 && read(m, b, sizeof b) == 3 && memcmp(b, "a\nb", 3) == 0);
    // Window size set on the master is seen by the slave.
    struct winsize ws = {.ws_row = 33, .ws_col = 101};
    CHECK(ioctl(m, TIOCSWINSZ, &ws) == 0);
    memset(&ws, 0, sizeof ws);
    CHECK(ioctl(s, TIOCGWINSZ, &ws) == 0 && ws.ws_row == 33 && ws.ws_col == 101);
    // Nonblocking master read with nothing pending.
    fcntl(m, F_SETFL, O_NONBLOCK);
    CHECK(read(m, b, sizeof b) == -1 && errno == EAGAIN);
    fcntl(m, F_SETFL, 0);
    // Slave closed: master read gets EIO, poll reports POLLHUP.
    close(s);
    struct pollfd p = {m, POLLIN, 0};
    CHECK(poll(&p, 1, 1000) == 1 && (p.revents & POLLHUP));
    CHECK(read(m, b, sizeof b) == -1 && errno == EIO);
    close(m);
    CHECK(stat(name, &st) == -1 && errno == ENOENT);
}

static void t_locked(void) {
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(m >= 0);
    char *name = ptsname(m);
    CHECK(open(name, O_RDWR) == -1 && errno == EIO); // still locked
    CHECK(unlockpt(m) == 0);
    int s = ioctl(m, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(s >= 0 && isatty(s) && (fcntl(s, F_GETFD) & FD_CLOEXEC));
    close(s);
    close(m);
}

static volatile sig_atomic_t got_winch, got_hup;
static void on_winch(int s) { (void)s; got_winch = 1; }

static void t_forkpty(void) {
    int m;
    struct winsize ws = {.ws_row = 24, .ws_col = 80};
    pid_t c = forkpty(&m, NULL, NULL, &ws);
    CHECK(c >= 0);
    if (c == 0) {
        // Child: session leader with the pty as controlling terminal.
        if (getsid(0) != getpid() || tcgetpgrp(0) != getpid()) _exit(10);
        int t = open("/dev/tty", O_RDWR);
        if (t < 0) _exit(11);
        close(t);
        signal(SIGWINCH, on_winch);
        printf("ready\n");
        fflush(stdout);
        char line[64];
        if (!fgets(line, sizeof line, stdin)) _exit(12);
        printf("child got %s", line);
        fflush(stdout);
        while (!got_winch) pause();
        printf("winch\n");
        fflush(stdout);
        // Ctrl-C from the master kills us via SIGINT.
        for (;;) pause();
    }
    CHECK(expect(m, "ready"));
    CHECK(write(m, "ping\n", 5) == 5);
    CHECK(expect(m, "child got ping"));
    ws.ws_col = 120;
    CHECK(ioctl(m, TIOCSWINSZ, &ws) == 0);
    CHECK(expect(m, "winch"));
    CHECK(write(m, "\x03", 1) == 1);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGINT);
    close(m);
}

static void t_hangup(void) {
    int m;
    pid_t c = forkpty(&m, NULL, NULL, NULL);
    CHECK(c >= 0);
    if (c == 0) {
        printf("up\n");
        fflush(stdout);
        for (;;) pause(); // SIGHUP default action terminates
    }
    CHECK(expect(m, "up"));
    close(m);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGHUP);
    // Slave survives hangup with SIGHUP ignored: read EOF, write EIO.
    int s;
    CHECK(openpty(&m, &s, NULL, NULL, NULL) == 0);
    close(m);
    char b[4];
    CHECK(read(s, b, 4) == 0);
    CHECK(write(s, "x", 1) == -1 && errno == EIO);
    close(s);
}

static void t_bulk(void) {
    int m, s;
    CHECK(openpty(&m, &s, NULL, NULL, NULL) == 0);
    struct termios t;
    tcgetattr(s, &t);
    cfmakeraw(&t);
    tcsetattr(s, TCSANOW, &t);
    static char big[300000], in[300000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = 'a' + i % 26;
    pid_t c = fork();
    if (c == 0) {
        close(m);
        _exit(write(s, big, sizeof big) == sizeof big ? 0 : 1);
    }
    close(s);
    size_t n = 0;
    while (n < sizeof in) {
        ssize_t r = read(m, in + n, sizeof in - n);
        CHECK(r > 0);
        n += r;
    }
    CHECK(memcmp(big, in, sizeof in) == 0);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(m);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    t_basic();
    t_locked();
    t_forkpty();
    t_hangup();
    t_bulk();
    printf("TEST PASS pty\n");
    return 0;
}
