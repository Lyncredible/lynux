// PSI triggers: writes to /proc/pressure/* and poll on them, as Linux's
// psi_write, psi_trigger_create and psi_trigger_poll.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *en(int e) {
    switch (e) {
    case EINVAL: return "EINVAL";
    case EBUSY: return "EBUSY";
    case EBADF: return "EBADF";
    case EPERM: return "EPERM";
    case EACCES: return "EACCES";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case EFAULT: return "EFAULT";
    default: {
        static char b[16];
        snprintf(b, sizeof b, "errno%d", e);
        return b;
    }
    }
}

static int revents(int fd) {
    struct pollfd p = {fd, POLLIN | POLLPRI | POLLOUT, 0};
    poll(&p, 1, 0);
    return p.revents;
}

// Writes len bytes of s to a fresh descriptor for file f.
static void try(const char *f, const char *what, const char *s, size_t len) {
    char path[64];
    snprintf(path, sizeof path, "/proc/pressure/%s", f);
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        printf("%s %s: open %s\n", f, what, en(errno));
        return;
    }
    ssize_t r = write(fd, s, len);
    if (r < 0)
        printf("%s %s: %s\n", f, what, en(errno));
    else
        printf("%s %s: %zd poll=%x\n", f, what, r, revents(fd));
    close(fd);
}

#define T(f, what, s) try(f, what, s, sizeof(s))

static void cases(const char *who) {
    printf("%s:\n", who);
    T("memory", "some", "some 150000 1000000");
    try("memory", "no-nul", "some 150000 1000000", 19);
    try("memory", "newline", "some 150000 1000000\n", 20);
    T("memory", "full", "full 150000 1000000");
    T("cpu", "full", "full 150000 1000000");
    T("io", "some", "some 150000 1000000");
    T("io", "bogus", "bogus 1 2");
    T("io", "zero-threshold", "some 0 1000000");
    T("io", "threshold-over", "some 2000000 1000000");
    T("io", "window-small", "some 100000 400000");
    T("io", "window-500ms", "some 100000 500000");
    T("io", "window-1", "some 1 1");
    T("io", "window-zero", "some 0 0");
    T("io", "window-100ms", "some 1000 100000");
    T("io", "window-2s", "some 100000 2000000");
    T("io", "window-10s", "some 100000 10000000");
    T("io", "window-big", "some 100000 11000000");
    T("io", "one-number", "some 100000");
    T("io", "space-first", " some 100000 1000000");
    T("io", "upper", "SOME 100000 1000000");
    try("io", "empty", "", 0);
    char longs[64];
    memset(longs, ' ', sizeof longs);
    memcpy(longs, "some 150000 1000000", 19);
    try("io", "long", longs, sizeof longs);
    T("io", "negative", "some -1 1000000");
}

int main(void) {
    struct stat st;
    stat("/proc/pressure/io", &st);
    printf("mode %o\n", st.st_mode & 07777);
    int fd = open("/proc/pressure/memory", O_RDWR);
    printf("untriggered poll=%x\n", revents(fd));
    static const char t[] = "some 150000 1000000";
    printf("first %zd\n", write(fd, t, sizeof t));
    ssize_t r = write(fd, t, sizeof t);
    printf("second %zd %s\n", r, en(errno));
    printf("triggered poll=%x\n", revents(fd));
    // dup shares the trigger; reopening through /proc/self/fd gets its own.
    int d = dup(fd);
    r = write(d, t, sizeof t);
    printf("dup %zd %s\n", r, en(errno));
    close(d);
    char self[64];
    snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
    int re = open(self, O_RDWR);
    printf("reopen poll=%x\n", revents(re));
    printf("reopen write %zd\n", write(re, t, sizeof t));
    close(re);
    char buf[8] = {0};
    lseek(fd, 0, SEEK_SET);
    printf("read %zd %.5s\n", read(fd, buf, 5), buf);
    close(fd);
    fd = open("/proc/pressure/io", O_RDONLY);
    r = write(fd, t, sizeof t);
    printf("rdonly %zd %s\n", r, en(errno));
    close(fd);
    cases("root");
    pid_t pid = fork();
    if (pid == 0) {
        if (setgid(1000) || setuid(1000))
            return 1;
        cases("user");
        return 0;
    }
    int status;
    waitpid(pid, &status, 0);
    printf("TEST PASS psitrig\n");
    return 0;
}
