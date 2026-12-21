#define _GNU_SOURCE
// /proc/iomem and /proc/ioports show addresses by the opener's
// credentials: a file opened as root keeps them after the opener drops
// privilege and rewinds, and so does a dup of it; a fresh open by the
// unprivileged user sees zeros, as does reopening the fd by /proc/self/fd.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

// Whether the first line's start-end range is all zeros.
static int zeroed(int fd) {
    char b[128] = {0};
    if (pread(fd, b, sizeof b - 1, 0) <= 0)
        return -1;
    return strspn(b, "0-") >= strcspn(b, " ");
}

int main(void) {
    mount("proc", "/proc", "proc", 0, NULL);
    const char *f[] = {"/proc/iomem", "/proc/ioports"};
    int fd[2];
    for (int i = 0; i < 2; i++) {
        fd[i] = open(f[i], O_RDONLY);
        printf("%s root zeroed %d\n", f[i], zeroed(fd[i]));
    }
    if (setresgid(2000, 2000, 2000) || setresuid(2000, 2000, 2000))
        return 1;
    for (int i = 0; i < 2; i++) {
        lseek(fd[i], 0, SEEK_SET);
        printf("%s rewound zeroed %d\n", f[i], zeroed(fd[i]));
        int n = open(f[i], O_RDONLY);
        printf("%s fresh zeroed %d\n", f[i], zeroed(n));
        close(n);
        n = dup(fd[i]);
        printf("%s dup zeroed %d\n", f[i], zeroed(n));
        close(n);
        char p[64];
        snprintf(p, sizeof p, "/proc/self/fd/%d", fd[i]);
        n = open(p, O_RDONLY);
        printf("%s reopened zeroed %d\n", f[i], zeroed(n));
        close(n);
    }
    printf("TEST PASS iomemcred\n");
    return 0;
}
