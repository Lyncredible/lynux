// /proc/mtrr: the firmware's variable-range MTRRs, root only; malformed
// or unknown writes rejected. Changing MTRRs is not supported.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void put(const char *v) {
    int fd = open("/proc/mtrr", O_WRONLY);
    int r = fd < 0 ? -1 : write(fd, v, strlen(v));
    printf("write '%.*s': %d errno %d\n", (int)strcspn(v, "\n"), v, r, r < 0 ? errno : 0);
    if (fd >= 0)
        close(fd);
}

int main(void) {
    mount("proc", "/proc", "proc", 0, NULL);
    struct stat st;
    stat("/proc/mtrr", &st);
    printf("mode %o size %ld\n", st.st_mode & 07777, (long)st.st_size);
    char b[512] = {0};
    int fd = open("/proc/mtrr", O_RDONLY);
    int n = read(fd, b, sizeof b - 1);
    close(fd);
    // The firmware's PCI hole: where it starts depends on the machine
    // (q35 or pc), but it ends at 4 GiB.
    unsigned long long base, bmb, size;
    char unit, type[32];
    int reg, count;
    int f = sscanf(b, "reg%d: base=0x%llx (%lluMB), size=%llu%cB, count=%d: %31s", &reg, &base, &bmb, &size, &unit,
                   &count, type);
    unsigned long long bytes = size << (unit == 'M' ? 20 : 10);
    printf("read %d lines %d fields %d reg %d count %d %s ends at 4G %d base MB %d\n", n > 0,
           (int)(strchr(b, '\n') - b == n - 1), f, reg, count, type, base + bytes == 1ULL << 32, bmb == base >> 20);
    for (char *p = strstr(b, "0x") + 2; p && strchr("0123456789abcdef", *p); p++)
        *p = 'N';
    for (char *p = b + 3; *p; p++)
        if (*p >= '0' && *p <= '9')
            *p = 'N';
    printf("%s", b);
    put("x");
    put("disable=5\n");
    put("base=0x100000000 size=0x1000 type=bogus\n");
    put("base=0x100000123 size=0x1000 type=uncachable\n");
    if (fork() == 0) {
        setresgid(2000, 2000, 2000);
        setresuid(2000, 2000, 2000);
        errno = 0;
        int u = open("/proc/mtrr", O_RDONLY);
        printf("user open %d errno %d\n", u < 0 ? -1 : 0, errno);
        u = open("/proc/mtrr", O_WRONLY);
        printf("user open w %d errno %d\n", u < 0 ? -1 : 0, errno);
        return 0;
    }
    wait(NULL);
    printf("TEST PASS procmtrr\n");
    return 0;
}
