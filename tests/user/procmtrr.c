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
    unsigned long long base = 0, bmb = 0, size = 0;
    char unit = 0, type[32] = "";
    int reg = -1, count = -1;
    char *nl = n > 0 ? strchr(b, '\n') : NULL;
    int f = n > 0 ? sscanf(b, "reg%d: base=0x%llx (%lluMB), size=%llu%cB, count=%d: %31s", &reg, &base, &bmb, &size,
                           &unit, &count, type)
                  : 0;
    if (f != 7 || !nl || nl - b != n - 1 || (unit != 'M' && unit != 'K')) {
        printf("unexpected layout: read %d fields %d: %s\n", n, f, b);
    } else {
        unsigned long long bytes = size << (unit == 'M' ? 20 : 10);
        printf("read one line: reg %d count %d %s ends at 4G %d base MB %d\n", reg, count, type,
               base + bytes == 1ULL << 32, bmb == base >> 20);
        // Mask the numbers: the hex base, then every decimal digit.
        for (char *p = strstr(b, "0x"); p && *p && p < nl; p++) {
            if (p[0] == '0' && p[1] == 'x')
                p += 2;
            if (!strchr("0123456789abcdef", *p) || !*p)
                break;
            *p = 'N';
        }
        for (char *p = b; *p; p++)
            if (*p >= '0' && *p <= '9')
                *p = 'N';
        printf("%s", b);
    }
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
