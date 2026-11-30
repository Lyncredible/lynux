// syslog(2) (dmesg), membarrier, landlock (disabled or present), /proc/vmstat.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)

// Make the kernel log a line: /dev/kmsg on Linux; on Lynux (no
// /dev/kmsg), an unimplemented syscall, which it logs.
static void klog_line(void) {
    int fd = open("/dev/kmsg", O_WRONLY);
    if (fd < 0 && errno == ENOENT && mknod("/dev/kmsg", S_IFCHR | 0644, makedev(1, 11)) == 0) {
        fd = open("/dev/kmsg", O_WRONLY);
        if (fd < 0) unlink("/dev/kmsg"); // no such device here
    }
    if (fd >= 0) {
        write(fd, "klog test\n", 10);
        close(fd);
    } else {
        syscall(500);
    }
}

static void on_alarm(int s) { (void)s; }

// Consume every unread byte with SYSLOG_ACTION_READ.
static void drain(void) {
    char b[4096];
    int u;
    while ((u = klogctl(9, 0, 0)) > 0)
        klogctl(2, b, u < (int)sizeof b ? u : (int)sizeof b);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    // The log: its size, then every line as "<level>[secs.usecs] text".
    int size = klogctl(10, 0, 0);
    CHECK(size >= 4096);
    char *b = malloc(size);
    int n = klogctl(3, b, size);
    CHECK(n > 0 && n <= size);
    int lines = 0, good = 0;
    for (char *p = b; p < b + n;) {
        char *e = memchr(p, '\n', b + n - p);
        if (!e) break;
        unsigned lvl;
        double t;
        lines++;
        if (sscanf(p, "<%u>[%lf]", &lvl, &t) == 2) good++;
        p = e + 1;
    }
    CHECK(lines > 0 && good == lines);
    // A short read ends on a line boundary.
    char small[200];
    n = klogctl(3, small, sizeof small);
    CHECK(n > 0 && n <= (int)sizeof small && small[0] == '<');
    CHECK(klogctl(9, 0, 0) >= 0);                 // SIZE_UNREAD
    CHECK(klogctl(3, 0, 10) == -1 && errno == EINVAL);
    CHECK(klogctl(99, 0, 0) == -1 && errno == EINVAL);
    // READ blocks while nothing is unread, and wakes on a new line.
    drain();
    CHECK(klogctl(9, 0, 0) == 0);
    int pp[2];
    CHECK(pipe(pp) == 0);
    pid_t rd = fork();
    if (rd == 0) {
        char buf[512];
        int m = klogctl(2, buf, sizeof buf);
        write(pp[1], &m, sizeof m);
        _exit(0);
    }
    close(pp[1]);
    struct pollfd pf = {pp[0], POLLIN, 0};
    CHECK(poll(&pf, 1, 500) == 0); // still blocked
    klog_line();
    int got = 0;
    CHECK(poll(&pf, 1, 3000) == 1 && read(pp[0], &got, sizeof got) == sizeof got && got > 0);
    close(pp[0]);
    waitpid(rd, 0, 0);
    // A signal interrupts it (no SA_RESTART: EINTR).
    drain();
    pid_t in = fork();
    if (in == 0) {
        struct sigaction sa = {.sa_handler = on_alarm};
        sigaction(SIGALRM, &sa, 0);
        alarm(1);
        char buf[64];
        _exit(klogctl(2, buf, sizeof buf) == -1 && errno == EINTR ? 0 : 1);
    }
    int ist;
    CHECK(waitpid(in, &ist, 0) == in && WIFEXITED(ist) && WEXITSTATUS(ist) == 0);
    // CLEAR (5) and READ_CLEAR (4) hide old lines from READ_ALL (3) but
    // keep them unread for READ (2).
    drain();
    klog_line();
    int u = klogctl(9, 0, 0);
    CHECK(u > 0);
    CHECK(klogctl(5, 0, 0) == 0);
    CHECK(klogctl(9, 0, 0) == u);
    CHECK(klogctl(3, b, size) == 0);
    klog_line();
    int u2 = klogctl(9, 0, 0);
    CHECK(u2 > u);
    CHECK(klogctl(4, b, size) == u2 - u); // the line since the clear
    CHECK(klogctl(3, b, size) == 0);
    CHECK(klogctl(9, 0, 0) == u2);
    CHECK(klogctl(2, b, size) == u2);
    CHECK(klogctl(9, 0, 0) == 0);

    // Unprivileged: refused (dmesg_restrict).
    FILE *r = fopen("/proc/sys/kernel/dmesg_restrict", "w");
    if (r) {
        fputs("1\n", r);
        fclose(r);
    }
    pid_t k = fork();
    if (k == 0) {
        if (setuid(65534) != 0) _exit(2);
        _exit(klogctl(3, small, sizeof small) == -1 && errno == EPERM ? 0 : 1);
    }
    int st;
    CHECK(waitpid(k, &st, 0) == k && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // membarrier: QUERY lists GLOBAL and PRIVATE_EXPEDITED; they work.
    long q = syscall(SYS_membarrier, 0, 0, 0);
    CHECK(q > 0 && (q & 1) && (q & 8) && (q & 16));
    CHECK(syscall(SYS_membarrier, 1, 0, 0) == 0);
    CHECK(syscall(SYS_membarrier, 16, 0, 0) == 0 && syscall(SYS_membarrier, 8, 0, 0) == 0);
    CHECK(syscall(SYS_membarrier, 3, 0, 0) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_membarrier, 0, 1, 0) == -1 && errno == EINVAL);

    // landlock: an ABI version, or EOPNOTSUPP when not enabled (Lynux).
    long abi = syscall(444, 0, 0, 1);
    CHECK(abi >= 1 || (abi == -1 && errno == EOPNOTSUPP));

    // /proc/vmstat has the free page count.
    FILE *f = fopen("/proc/vmstat", "r");
    char line[128];
    long freep = -1;
    while (f && fgets(line, sizeof line, f))
        sscanf(line, "nr_free_pages %ld", &freep);
    if (f) fclose(f);
    CHECK(freep > 0);
    if (fails == 0) printf("TEST PASS klog\n");
    return fails != 0;
}
