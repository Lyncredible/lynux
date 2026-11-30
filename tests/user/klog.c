// syslog(2) (dmesg), membarrier, landlock (disabled or present), /proc/vmstat.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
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
