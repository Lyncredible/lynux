// File leases (F_SETLEASE/F_GETLEASE) and dnotify (F_NOTIFY).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RT (SIGRTMIN + 1)

static void show(const char *what, long r) {
    if (r < 0)
        printf("%s: -1 %s\n", what, strerrorname_np(errno));
    else
        printf("%s: %ld\n", what, r);
}

static int cur_fd = -1;

// Collect queued SIGIO/RT signals for up to `ms` (after the first, 100 ms).
static void drain(const char *what, int ms) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGIO);
    sigaddset(&s, RT);
    printf("%s:", what);
    int n = 0;
    for (;;) {
        struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
        siginfo_t si;
        int sig = sigtimedwait(&s, &si, &ts);
        if (sig < 0)
            break;
        n++;
        printf(" [%s code %d band %#lx fd %s]", sig == SIGIO ? "SIGIO" : "RT", si.si_code,
               si.si_code > 0 && si.si_code != SI_KERNEL ? si.si_band : 0L,
               si.si_code > 0 && si.si_code != SI_KERNEL ? (si.si_fd == cur_fd ? "match" : "other")
                                                         : "-");
        ms = 100;
    }
    printf(" (%d)\n", n);
}

// /proc/locks LEASE lines, pid shown as self/other.
static void locks(const char *what) {
    printf("-- %s\n", what);
    FILE *f = fopen("/proc/locks", "r");
    char line[256];
    while (f && fgets(line, sizeof line, f)) {
        char kind[16], st[16], type[16], dev[64], end[16];
        int pid;
        long start;
        if (sscanf(line, "%*d: %15s %15s %15s %d %63s %ld %15s", kind, st, type, &pid, dev,
                   &start, end) != 7 ||
            strcmp(kind, "LEASE"))
            continue;
        printf("  %s %s %s %s %ld %s\n", kind, st, type, pid == getpid() ? "self" : "other",
               start, end);
        // The raw line, pid and device replaced, for the column layout.
        char *pp = strstr(line, type) + strlen(type);
        char *q = pp;
        while (*q == ' ')
            q++;
        char *dv = strchr(q, ' ');
        char *de = strchr(dv + 1, ' ');
        printf("  raw [%.*sPID DEV%s", (int)(q - line), line, de);
    }
    if (f)
        fclose(f);
}

static void child_open(const char *what, int flags) {
    pid_t c = fork();
    if (c == 0) {
        int fd = open("/t/f", flags);
        show(what, fd < 0 ? -1 : 0);
        fflush(stdout);
        _exit(0);
    }
    waitpid(c, NULL, 0);
}

static void sysctl(const char *path, const char *v) {
    int fd = open(path, O_WRONLY);
    show(path, fd < 0 ? -1 : write(fd, v, strlen(v)));
    close(fd);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(void) {
    printf("first\n");
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGIO);
    sigaddset(&s, RT);
    sigprocmask(SIG_BLOCK, &s, NULL);
    mkdir("/t", 0777);
    close(open("/t/f", O_RDWR | O_CREAT, 0644));

    // Argument and file checks.
    int fd = open("/t/f", O_RDONLY);
    cur_fd = fd;
    show("getlease none", fcntl(fd, F_GETLEASE));
    show("setlease bad", fcntl(fd, F_SETLEASE, 5));
    int p[2];
    if (pipe(p))
        return 1;
    show("setlease pipe", fcntl(p[0], F_SETLEASE, F_RDLCK));
    show("getlease pipe", fcntl(p[0], F_GETLEASE));
    close(p[0]);
    close(p[1]);
    int dfd = open("/t", O_RDONLY);
    show("setlease dir", fcntl(dfd, F_SETLEASE, F_RDLCK));
    close(dfd);
    int opath = open("/t/f", O_PATH);
    show("setlease opath", fcntl(opath, F_SETLEASE, F_RDLCK));
    close(opath);
    int wfd = open("/t/f", O_WRONLY);
    show("rdlease on wronly", fcntl(wfd, F_SETLEASE, F_RDLCK));
    show("wrlease on wronly with reader", fcntl(wfd, F_SETLEASE, F_WRLCK));
    show("rdlease with writer", fcntl(fd, F_SETLEASE, F_RDLCK));
    close(wfd);
    int rw = open("/t/f", O_RDWR);
    show("rdlease on rdwr", fcntl(rw, F_SETLEASE, F_RDLCK));
    close(rw);
    show("unlck no lease", fcntl(fd, F_SETLEASE, F_UNLCK));

    // A read lease; owner and fdinfo.
    show("setlease rd", fcntl(fd, F_SETLEASE, F_RDLCK));
    show("getlease rd", fcntl(fd, F_GETLEASE));
    show("getown after lease", fcntl(fd, F_GETOWN) == getpid());
    show("setlease rd again", fcntl(fd, F_SETLEASE, F_RDLCK));
    show("wrlease upgrade", fcntl(fd, F_SETLEASE, F_WRLCK));
    show("getlease after upgrade", fcntl(fd, F_GETLEASE));
    show("downgrade", fcntl(fd, F_SETLEASE, F_RDLCK));
    locks("read lease");
    int fd2 = open("/t/f", O_RDONLY);
    show("second reader no break", fd2 >= 0);
    show("second lease", fcntl(fd2, F_SETLEASE, F_RDLCK));
    locks("two leases");
    int fd3 = dup(fd2);
    show("dup getlease", fcntl(fd3, F_GETLEASE));
    close(fd2);
    locks("after close one dup");
    close(fd3);
    locks("after close second");
    drain("no signal yet", 100);

    // A writer breaks it: non-blocking open fails, the holder is signalled.
    child_open("child wr nonblock", O_WRONLY | O_NONBLOCK);
    drain("break signal", 1000);
    show("getlease breaking", fcntl(fd, F_GETLEASE));
    locks("breaking");
    show("setlease rd while breaking", fcntl(fd, F_SETLEASE, F_RDLCK));
    show("release", fcntl(fd, F_SETLEASE, F_UNLCK));
    show("getlease released", fcntl(fd, F_GETLEASE));
    locks("released");

    // Blocking opener waits for the release; F_SETSIG picks the signal.
    fcntl(fd, F_SETSIG, RT);
    show("setlease rd 2", fcntl(fd, F_SETLEASE, F_RDLCK));
    int told[2];
    pipe(told);
    pid_t c = fork();
    if (c == 0) {
        double t = now();
        int f = open("/t/f", O_WRONLY);
        t = now() - t;
        close(told[1]);
        read(told[0], (char[1]){0}, 1); // its line first
        printf("child blocking open: %d waited %d\n", f >= 0, t > 0.15);
        fflush(stdout);
        _exit(0);
    }
    drain("rt break signal", 1000);
    usleep(200000);
    show("release 2", fcntl(fd, F_SETLEASE, F_UNLCK));
    fflush(stdout);
    close(told[1]);
    waitpid(c, NULL, 0);

    // Truncation breaks a read lease too; a reader does not.
    show("setlease rd 3", fcntl(fd, F_SETLEASE, F_RDLCK));
    child_open("child rd nonblock", O_RDONLY | O_NONBLOCK);
    drain("reader no signal", 200);
    c = fork();
    if (c == 0) {
        int r = truncate("/t/f", 0);
        usleep(200000); // its parent's lines first
        show("child truncate", r);
        fflush(stdout);
        _exit(0);
    }
    drain("truncate signal", 1000);
    show("release 3", fcntl(fd, F_SETLEASE, F_UNLCK));
    waitpid(c, NULL, 0);
    close(fd);

    // A write lease: readers downgrade it, writers remove it.
    fd = open("/t/f", O_WRONLY);
    cur_fd = fd;
    show("setlease wr", fcntl(fd, F_SETLEASE, F_WRLCK));
    show("getlease wr", fcntl(fd, F_GETLEASE));
    locks("write lease");
    child_open("child rd vs wrlease", O_RDONLY | O_NONBLOCK);
    drain("wr break by reader", 1000);
    show("getlease downgrade target", fcntl(fd, F_GETLEASE));
    locks("write lease breaking");
    show("downgrade 2", fcntl(fd, F_SETLEASE, F_RDLCK));
    show("getlease after downgrade", fcntl(fd, F_GETLEASE));
    locks("downgraded");
    show("release 4", fcntl(fd, F_SETLEASE, F_UNLCK));

    // lease-break-time: an unreleased lease is removed when it runs out.
    sysctl("/proc/sys/fs/lease-break-time", "1");
    show("setlease wr 2", fcntl(fd, F_SETLEASE, F_WRLCK));
    c = fork();
    if (c == 0) {
        double t = now();
        int f = open("/t/f", O_RDONLY);
        double w = now() - t;
        printf("child open after timeout: %d waited %d\n", f >= 0, w > 0.5 && w < 3);
        fflush(stdout);
        _exit(0);
    }
    drain("timeout break signal", 1000);
    waitpid(c, NULL, 0);
    show("getlease after timeout", fcntl(fd, F_GETLEASE));
    locks("after timeout");
    sysctl("/proc/sys/fs/lease-break-time", "45");

    // Closing removes the lease; others' files need CAP_LEASE.
    show("setlease wr 3", fcntl(fd, F_SETLEASE, F_WRLCK));
    close(fd);
    locks("after close");
    c = fork();
    if (c == 0) {
        if (setuid(65534))
            _exit(1);
        int f = open("/t/f", O_RDONLY);
        show("non-owner lease", fcntl(f, F_SETLEASE, F_RDLCK));
        show("non-owner unlock", fcntl(f, F_SETLEASE, F_UNLCK));
        int dfd = open("/t", O_RDONLY);
        show("non-owner dir lease", fcntl(dfd, F_SETLEASE, F_RDLCK));
        fflush(stdout);
        _exit(0);
    }
    waitpid(c, NULL, 0);
    if (chown("/t/f", 65534, 65534))
        printf("chown failed\n");
    c = fork();
    if (c == 0) {
        if (setuid(65534))
            _exit(1);
        int f = open("/t/f", O_RDONLY);
        show("owner lease", fcntl(f, F_SETLEASE, F_RDLCK));
        fflush(stdout);
        _exit(0);
    }
    waitpid(c, NULL, 0);
    sysctl("/proc/sys/fs/leases-enable", "0");
    fd = open("/t/f", O_RDONLY);
    show("leases disabled", fcntl(fd, F_SETLEASE, F_RDLCK));
    show("getlease disabled", fcntl(fd, F_GETLEASE));
    close(fd);
    sysctl("/proc/sys/fs/leases-enable", "1");
    int pp[2];
    pipe(pp);
    show("pipe unlock", fcntl(pp[0], F_SETLEASE, F_UNLCK));
    show("pipe lease", fcntl(pp[0], F_SETLEASE, F_RDLCK));
    close(pp[0]);
    close(pp[1]);
    // proc_dointvec: signed, unclamped.
    sysctl("/proc/sys/fs/dir-notify-enable", "5");
    sysctl("/proc/sys/fs/lease-break-time", "-1");
    sysctl("/proc/sys/fs/leases-enable", "x");
    {
        char b[32] = "";
        int r = open("/proc/sys/fs/lease-break-time", O_RDONLY);
        read(r, b, sizeof b - 1);
        close(r);
        printf("lease-break-time read: %s", b);
    }
    sysctl("/proc/sys/fs/lease-break-time", "45");
    sysctl("/proc/sys/fs/dir-notify-enable", "1");

    // dnotify.
    mkdir("/t/d", 0777);
    mkdir("/t/d/sub", 0777);
    close(open("/t/d/x", O_RDWR | O_CREAT, 0644));
    int ffd = open("/t/f", O_RDONLY);
    show("notify on file", fcntl(ffd, F_NOTIFY, DN_CREATE));
    close(ffd);
    dfd = open("/t/d", O_RDONLY);
    cur_fd = dfd;
    show("notify create", fcntl(dfd, F_NOTIFY, DN_CREATE));
    close(open("/t/d/a", O_RDWR | O_CREAT, 0644));
    drain("create a", 500);
    close(open("/t/d/b", O_RDWR | O_CREAT, 0644));
    drain("create b oneshot", 200);
    show("notify create multi", fcntl(dfd, F_NOTIFY, DN_CREATE | DN_MULTISHOT));
    close(open("/t/d/c", O_RDWR | O_CREAT, 0644));
    mkdir("/t/d/e", 0777);
    drain("create c and e", 500);
    close(open("/t/d/sub/deep", O_RDWR | O_CREAT, 0644));
    drain("create in subdir", 200);
    unlink("/t/d/c");
    drain("unlink no delete mask", 200);
    show("notify all", fcntl(dfd, F_NOTIFY,
                             DN_ACCESS | DN_MODIFY | DN_CREATE | DN_DELETE | DN_RENAME | DN_ATTRIB |
                                 DN_MULTISHOT));
    int xf = open("/t/d/x", O_RDWR);
    write(xf, "hi", 2);
    drain("modify", 500);
    char buf[4];
    pread(xf, buf, 2, 0);
    drain("access", 500);
    fchmod(xf, 0600);
    drain("attrib", 500);
    close(xf);
    drain("close", 200);
    unlink("/t/d/b");
    drain("delete", 500);
    rename("/t/d/a", "/t/d/a2");
    drain("rename within", 500);
    rename("/t/d/a2", "/t/a3");
    drain("rename out", 500);
    rename("/t/a3", "/t/d/a4");
    drain("rename in", 500);
    chmod("/t/d", 0755);
    drain("chmod dir itself", 500);
    close(open("/t/d/sub/deep2", O_RDWR | O_CREAT, 0644));
    drain("subdir create", 200);

    // Signals with F_SETSIG; masks are per descriptor.
    fcntl(dfd, F_SETSIG, RT);
    close(open("/t/d/g", O_RDWR | O_CREAT, 0644));
    drain("rt create", 500);
    int dfd2 = open("/t/d", O_RDONLY);
    show("notify second fd delete", fcntl(dfd2, F_NOTIFY, DN_DELETE | DN_MULTISHOT));
    unlink("/t/d/g");
    drain("delete both fds", 500);
    show("notify off", fcntl(dfd, F_NOTIFY, 0));
    close(open("/t/d/h", O_RDWR | O_CREAT, 0644));
    drain("after off", 200);
    unlink("/t/d/h");
    drain("second fd still", 500);
    close(dfd2);
    unlink("/t/d/x");
    drain("after close", 200);
    int pfd = open("/t/d", O_PATH);
    show("notify opath", fcntl(pfd, F_NOTIFY, DN_CREATE));
    close(pfd);
    show("notify bad bits", fcntl(dfd, F_NOTIFY, 0x40));
    sysctl("/proc/sys/fs/dir-notify-enable", "0");
    show("notify disabled", fcntl(dfd, F_NOTIFY, DN_CREATE));
    sysctl("/proc/sys/fs/dir-notify-enable", "1");
    printf("TEST PASS leases\n");
    return 0;
}
