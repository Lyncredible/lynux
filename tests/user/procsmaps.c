// /proc/self/smaps (including VmFlags "sl" for mseal), smaps_rollup and numa_maps.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define P 4096

static char buf[131072];

static void read_file(const char *path) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    size_t n = 0;
    ssize_t r;
    while (n + 1 < sizeof buf && (r = read(fd, buf + n, sizeof buf - 1 - n)) > 0)
        n += (size_t)r;
    buf[n] = 0;
    close(fd);
    CHECK(n > 0);
}

static unsigned long field_kb(const char *block, const char *name) {
    const char *p = strstr(block, name);
    CHECK(p);
    unsigned long v = 0;
    CHECK(sscanf(p + strlen(name), "%lu kB", &v) == 1);
    return v;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    // Map 4 pages with guard pages around them so VMA boundaries are distinct.
    char *area = mmap(0, 6 * P, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
    char *rw = mmap(area + P, 4 * P, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(rw == area + P);
    // Touch 2 of the 4 pages.
    rw[0] = 1;
    rw[2 * P] = 2;
    // Seal page 1 (offset P) and set mbind MPOL_BIND on page 3 (offset 3*P).
    CHECK(syscall(462, rw + P, P, 0) == 0);
    unsigned long node0 = 1;
    CHECK(syscall(SYS_mbind, rw + 3 * P, P, 2, &node0, 64, 0) == 0);

    // /proc/self/smaps: check page 0 (resident, not sealed) and page 1 (sealed -> VmFlags "sl").
    read_file("/proc/self/smaps");
    char key[64];
    snprintf(key, sizeof key, "%08lx-%08lx ", (unsigned long)rw, (unsigned long)(rw + P));
    char *b0 = strstr(buf, key);
    CHECK(b0);
    CHECK(field_kb(b0, "Size:") == 4);
    CHECK(field_kb(b0, "Rss:") == 4);
    CHECK(field_kb(b0, "Anonymous:") == 4);
    CHECK(field_kb(b0, "Private_Dirty:") == 4);
    char *vf0 = strstr(b0, "VmFlags:");
    CHECK(vf0);
    char *vf0_end = strchr(vf0, '\n');
    CHECK(vf0_end);
    *vf0_end = 0;
    CHECK(strstr(vf0, " rd ") && strstr(vf0, " wr ") && !strstr(vf0, " sl "));
    *vf0_end = '\n';

    snprintf(key, sizeof key, "%08lx-%08lx ", (unsigned long)(rw + P), (unsigned long)(rw + 2 * P));
    char *b1 = strstr(buf, key);
    CHECK(b1);
    CHECK(field_kb(b1, "Size:") == 4);
    CHECK(field_kb(b1, "Rss:") == 0);
    char *vf1 = strstr(b1, "VmFlags:");
    CHECK(vf1);
    char *vf1_end = strchr(vf1, '\n');
    CHECK(vf1_end);
    *vf1_end = 0;
    CHECK(strstr(vf1, " sl ") != NULL);
    *vf1_end = '\n';
    puts("smaps ok");

    // /proc/self/smaps_rollup
    read_file("/proc/self/smaps_rollup");
    CHECK(strstr(buf, "[rollup]\n") != NULL);
    unsigned long rss = field_kb(buf, "Rss:");
    unsigned long pss = field_kb(buf, "Pss:");
    unsigned long anon = field_kb(buf, "Anonymous:");
    CHECK(rss >= 8 && pss > 0 && pss <= rss && anon >= 8);
    puts("rollup ok");

    // /proc/self/numa_maps: page 0 is default with N0=1, page 3 is bind:0.
    read_file("/proc/self/numa_maps");
    snprintf(key, sizeof key, "%08lx default ", (unsigned long)rw);
    char *n0 = strstr(buf, key);
    CHECK(n0);
    char *n0_end = strchr(n0, '\n');
    CHECK(n0_end);
    *n0_end = 0;
    CHECK(strstr(n0, "anon=1") && strstr(n0, "N0=1") && strstr(n0, "kernelpagesize_kB=4"));
    *n0_end = '\n';

    snprintf(key, sizeof key, "%08lx bind:0\n", (unsigned long)(rw + 3 * P));
    CHECK(strstr(buf, key) != NULL);
    puts("numa_maps ok");

    puts("TEST PASS procsmaps");
    return 0;
}
