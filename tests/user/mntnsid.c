// listmount and statmount in another mount namespace, named by
// mnt_ns_id or an nsfs fd (mnt_ns_fd), and who may look.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct req {
    uint32_t size, ns_fd;
    uint64_t mnt_id, param, ns_id;
};
#ifndef LSMT_ROOT
#define LSMT_ROOT 0xffffffffffffffffULL
#endif
#define NS_GET_MNTNS_ID 0x8008b705

static long lm(uint32_t fd, uint64_t ns, uint64_t *ids, int n) {
    struct req r = {32, fd, LSMT_ROOT, 0, ns};
    return syscall(458, &r, ids, n, 0);
}

static uint64_t buf[1024];
static uint64_t want_ns;
// statmount mount point, type and namespace id (compared with want_ns);
// returns 0 or -errno.
static int sm(uint32_t fd, uint64_t ns, uint64_t id, char *out, size_t n) {
    struct req r = {32, fd, id, 0x10 | 0x20 | 0x40, ns};
    if (syscall(457, &r, buf, sizeof buf, 0))
        return -errno;
    char *b = (char *)buf, *str = b + 512 + 0;
    uint32_t point = *(uint32_t *)(b + 108), type = *(uint32_t *)(b + 36);
    snprintf(out, n, "%s %s ns %s", str + point, str + type,
             *(uint64_t *)(b + 112) == want_ns ? "named" : "other");
    return 0;
}

int main(void) {
    int p[2], q[2];
    pipe(p), pipe(q);
    pid_t c = fork();
    if (!c) {
        if (unshare(CLONE_NEWNS) || mount(0, "/", 0, MS_REC | MS_PRIVATE, 0)) {
            printf("child unshare: errno %d\n", errno);
            _exit(1);
        }
        mkdir("/tmp", 01777);
        mkdir("/tmp/mx", 0755);
        if (mount("tmpfs", "/tmp/mx", "tmpfs", 0, 0))
            printf("child mount: errno %d\n", errno);
        write(p[1], "r", 1);
        char x;
        read(q[0], &x, 1);
        _exit(0);
    }
    char x;
    read(p[0], &x, 1);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/mnt", c);
    int nsfd = open(path, O_RDONLY);
    int myfd = open("/proc/self/ns/mnt", O_RDONLY);
    uint64_t id = 0, mine = 0;
    if (ioctl(nsfd, NS_GET_MNTNS_ID, &id) || ioctl(myfd, NS_GET_MNTNS_ID, &mine)) {
        printf("NS_GET_MNTNS_ID: errno %d\n", errno);
        return 1;
    }
    uint64_t a[256], b[256];
    long na = lm(0, mine, a, 256), nb = lm(0, id, b, 256);
    printf("own by id: %d; other by id: one more mount %d\n", na > 0, nb == na + 1);
    long nf = lm(nsfd, 0, b, 256);
    printf("other by fd: one more mount %d\n", nf == na + 1);
    char s[256];
    want_ns = id;
    int r = sm(0, id, b[nb - 1], s, sizeof s);
    printf("statmount newest by id: %d %s\n", r, r ? "" : s);
    r = sm(nsfd, 0, b[nb - 1], s, sizeof s);
    printf("statmount newest by fd: %d %s\n", r, r ? "" : s);
    r = sm(0, 0, b[nb - 1], s, sizeof s);
    printf("statmount it in own namespace: %d\n", r);
    r = sm(0, id, a[na - 1], s, sizeof s);
    printf("statmount own mount in other: %d\n", r);
    long n = lm(0, id + 1000, a, 256);
    printf("listmount bad id: %ld errno %d\n", n, n < 0 ? errno : 0);
    n = lm(nsfd, id, a, 256);
    printf("listmount fd and id: %ld errno %d\n", n, n < 0 ? errno : 0);
    int pfd = open("/proc/self/stat", O_RDONLY);
    n = lm(pfd, 0, a, 256);
    printf("listmount non-ns fd: %ld errno %d\n", n, n < 0 ? errno : 0);
    r = sm(0, id + 1000, b[nb - 1], s, sizeof s);
    printf("statmount bad id: %d\n", r);
    // STATMOUNT_BY_FD with the child's namespace id: the fd is the
    // parent's /tmp (a path the child has a different mount under).
    int tfd = open("/tmp", O_RDONLY | O_DIRECTORY);
    struct req br = {32, (uint32_t)tfd, 0, 0x10 | 0x20 | 0x40, id};
    r = syscall(457, &br, buf, sizeof buf, 1 /* STATMOUNT_BY_FD */);
    if (r == 0) {
        char *bb = (char *)buf;
        printf("statmount by fd, other ns id: 0 %s %s ns %s\n", bb + 512 + *(uint32_t *)(bb + 108),
               bb + 512 + *(uint32_t *)(bb + 36), *(uint64_t *)(bb + 112) == mine ? "own" : "other");
    } else {
        printf("statmount by fd, other ns id: -1 errno %d\n", errno);
    }
    br.ns_id = mine;
    r = syscall(457, &br, buf, sizeof buf, 1);
    printf("statmount by fd, own ns id: %d\n", r == 0 ? 0 : -errno);
    pid_t u = fork();
    if (!u) {
        if (setresuid(65534, 65534, 65534))
            _exit(1);
        n = lm(0, id, a, 256);
        printf("unprivileged listmount other: %ld errno %d\n", n, n < 0 ? errno : 0);
        n = lm(nsfd, 0, a, 256);
        printf("unprivileged listmount other by fd: one more mount %d\n", n == na + 1);
        r = sm(0, id, b[nb - 1], s, sizeof s);
        printf("unprivileged statmount other: %d\n", r);
        r = sm(nsfd, 0, b[nb - 1], s, sizeof s);
        printf("unprivileged statmount other by fd: %d %s\n", r, r ? "" : s);
        printf("unprivileged listmount own: %d\n", lm(0, mine, a, 256) > 0);
        _exit(0);
    }
    waitpid(u, 0, 0);
    write(q[1], "q", 1);
    waitpid(c, 0, 0);
    printf("TEST PASS mntnsid\n");
    return 0;
}
