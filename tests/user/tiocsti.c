// TIOCSTI: faking input on a terminal. Without dev.tty.legacy_tiocsti only
// CAP_SYS_ADMIN may; otherwise the caller's controlling tty only. The byte
// goes through the line discipline (echoed, line-buffered).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static void sysctl(const char *v) {
    int f = open("/proc/sys/dev/tty/legacy_tiocsti", O_WRONLY);
    if (f < 0 || write(f, v, 1) != 1)
        printf("legacy_tiocsti write failed\n");
    close(f);
}

static void sti(const char *label, int fd, const char *s) {
    for (; *s; s++) {
        int r = ioctl(fd, TIOCSTI, s);
        if (r < 0) {
            printf("%s: TIOCSTI errno %d\n", label, errno);
            return;
        }
    }
    printf("%s: ok\n", label);
}

// What a reader of `fd` can get now, with \r and \n spelled out.
static void drain(const char *label, int fd) {
    char b[64] = {0}, out[160] = {0};
    struct pollfd p = {fd, POLLIN, 0};
    int n = 0;
    if (poll(&p, 1, 200) > 0)
        n = read(fd, b, sizeof b - 1);
    for (int i = 0, k = 0; i < n; i++)
        k += sprintf(out + k, b[i] == '\n' ? "\\n" : b[i] == '\r' ? "\\r" : "%c", b[i]);
    printf("%s: [%s]\n", label, out);
}

// In a new session with the pty slave as controlling tty, as `uid`.
static void child(const char *legacy, int uid) {
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    grantpt(m);
    unlockpt(m);
    char *name = ptsname(m);
    int other = open(name, O_RDWR | O_NOCTTY);
    sysctl(legacy);
    pid_t c = fork();
    if (c == 0) {
        setsid();
        int s = open(name, O_RDWR);
        if (uid) {
            setgid(uid);
            setuid(uid);
        }
        char lb[64];
        snprintf(lb, sizeof lb, "legacy %s uid %d ctty", legacy, uid);
        sti(lb, s, "ab\n");
        drain("  slave reads", s);
        drain("  master reads", m);
        snprintf(lb, sizeof lb, "legacy %s uid %d bad pointer", legacy, uid);
        int r = ioctl(s, TIOCSTI, (char *)8);
        int e = errno;
        printf("%s: %d errno %d\n", lb, r, r < 0 ? e : 0);
        // A second pty, which is not this session's terminal.
        int m2 = posix_openpt(O_RDWR | O_NOCTTY);
        grantpt(m2);
        unlockpt(m2);
        int s2 = open(ptsname(m2), O_RDWR | O_NOCTTY);
        snprintf(lb, sizeof lb, "legacy %s uid %d other tty", legacy, uid);
        sti(lb, s2, "x\n");
        drain("  other slave reads", s2);
        snprintf(lb, sizeof lb, "legacy %s uid %d master", legacy, uid);
        sti(lb, m, "y");
        drain("  master reads", m);
        _exit(0);
    }
    waitpid(c, 0, 0);
    close(other);
    close(m);
}

int main(void) {
    child("0", 0);
    child("0", 65534);
    child("1", 65534);
    child("1", 0);
    sysctl("0");
    printf("TEST PASS tiocsti\n");
    return 0;
}
