// pread/pwrite on writable proc files: /proc/sys entries take them (the
// offset is the file position), per-process control files differ.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void cur(int fd) {
    char b[64] = {0};
    pread(fd, b, sizeof b - 1, 0);
    b[strcspn(b, "\n")] = 0;
    printf(" [%s]", b);
}

static void probe(const char *p, const char *v, const char *v1) {
    int fd = open(p, O_RDWR);
    if (fd < 0) {
        printf("%s: open errno %d\n", p, errno);
        return;
    }
    char b[64] = {0};
    ssize_t r = pread(fd, b, sizeof b - 1, 0);
    int re = errno;
    b[strcspn(b, "\n")] = 0;
    char old[64];
    snprintf(old, sizeof old, "%s", b);
    ssize_t w0 = pwrite(fd, v, strlen(v), 0);
    int we = errno;
    // (The length read depends on the environment: whether it worked.)
    printf("%s: pread %d errno %d, pwrite at 0 %zd errno %d", p, r > 0, r < 0 ? re : 0, w0, w0 < 0 ? we : 0);
    if (w0 > 0)
        cur(fd);
    ssize_t w1 = pwrite(fd, v1, strlen(v1), 1);
    printf(", at 1 %zd errno %d", w1, w1 < 0 ? errno : 0);
    if (w1 > 0)
        cur(fd);
    off_t pos = lseek(fd, 0, SEEK_CUR);
    printf(", position %ld\n", (long)pos);
    // Put back what was there.
    if (r > 0) {
        lseek(fd, 0, SEEK_SET);
        strcat(old, "\n");
        write(fd, old, strlen(old));
    }
    close(fd);
}

int main(void) {
    probe("/proc/sys/fs/mqueue/msg_max", "7\n", "9\n");
    probe("/proc/sys/fs/pipe-max-size", "1048576\n", "2097152\n");
    probe("/proc/sys/fs/lease-break-time", "45\n", "46\n");
    probe("/proc/sys/kernel/perf_event_paranoid", "3\n", "1\n");
    probe("/proc/sys/vm/swappiness", "61\n", "62\n");
    probe("/proc/sys/kernel/hostname", "hh\n", "zz\n");
    probe("/proc/self/oom_score_adj", "5\n", "7\n");
    probe("/proc/self/comm", "x\n", "y\n");
    probe("/proc/self/timens_offsets", "monotonic 0 0\n", "monotonic 0 0\n");
    probe("/proc/self/setgroups", "allow\n", "allow\n");
    probe("/proc/self/uid_map", "0 0 1\n", "0 0 1\n");
    // A string entry holding digits is still a string; writes at its end
    // append, past it are refused.
    int h = open("/proc/sys/kernel/hostname", O_RDWR);
    char old[80] = {0};
    pread(h, old, sizeof old - 1, 0);
    printf("hostname 123: %zd", pwrite(h, "123\n", 4, 0));
    cur(h);
    printf(", zz at 1: %zd", pwrite(h, "zz\n", 3, 1));
    cur(h);
    printf(", ab at 3 (the end): %zd", pwrite(h, "ab\n", 3, 3));
    cur(h);
    ssize_t past = pwrite(h, "cd\n", 3, 9);
    printf(", cd at 9 (past it): %zd errno %d", past, past < 0 ? errno : 0);
    cur(h);
    printf("\n");
    pwrite(h, old, strlen(old), 0);
    close(h);
    printf("TEST PASS ctlpwrite\n");
    return 0;
}
