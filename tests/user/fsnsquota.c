// open_tree_attr(467), file_getattr(468), file_setattr(469), listns(470),
// quotactl(179) and quotactl_fd(443).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

struct t_mount_attr {
    uint64_t attr_set, attr_clr, propagation, userns_fd;
};
struct t_file_attr {
    uint64_t fa_xflags;
    uint32_t fa_extsize, fa_nextents, fa_projid, fa_cowextsize;
};
struct t_ns_id_req {
    uint32_t size, spare;
    uint64_t ns_id;
    uint32_t ns_type, spare2;
    uint64_t user_ns_id;
};

#define T_OPEN_TREE_CLONE 1U
#define T_OPEN_TREE_CLOEXEC O_CLOEXEC
#define T_MOUNT_ATTR_RDONLY 1ULL
#define T_MNT_NS (1U << 17)
#define T_QCMD(cmd, type) (((cmd) << 8) | ((type) & 0xff))

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    mkdir("/mnt", 0755);
    CHECK(mount("t", "/mnt", "tmpfs", 0, 0) == 0);
    int fd = open("/mnt/f", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);

    // open_tree_attr (467)
    struct t_mount_attr ma = { .attr_set = T_MOUNT_ATTR_RDONLY };
    ERR(syscall(467, AT_FDCWD, "/mnt", T_OPEN_TREE_CLONE | T_OPEN_TREE_CLOEXEC, &ma, 16), EINVAL);
    ERR(syscall(467, AT_FDCWD, "/mnt", T_OPEN_TREE_CLOEXEC, &ma, sizeof ma), EBUSY);
    long tfd = syscall(467, AT_FDCWD, "/mnt", T_OPEN_TREE_CLONE | T_OPEN_TREE_CLOEXEC, &ma, sizeof ma);
    CHECK(tfd >= 0 && fcntl(tfd, F_GETFD) == FD_CLOEXEC);
    // Mounting the detached RO tree at /mnt2 enforces read-only.
    mkdir("/mnt2", 0755);
    CHECK(syscall(429, (int)tfd, "", AT_FDCWD, "/mnt2", 4 /* MOVE_MOUNT_F_EMPTY_PATH */) == 0);
    ERR(open("/mnt2/new", O_CREAT | O_WRONLY, 0600), EROFS);
    close((int)tfd);
    puts("open_tree_attr ok");

    // file_getattr (468) and file_setattr (469)
    struct t_file_attr fa;
    memset(&fa, 0xaa, sizeof fa);
    CHECK(syscall(468, AT_FDCWD, "/mnt/f", &fa, sizeof fa, 0) == 0);
    CHECK(fa.fa_xflags == 0);
    ERR(syscall(468, AT_FDCWD, "/mnt/f", &fa, 16, 0), EINVAL);
    ERR(syscall(468, AT_FDCWD, "/mnt/f", &fa, sizeof fa, 1), EINVAL);
    ERR(syscall(468, AT_FDCWD, "/mnt/nope", &fa, sizeof fa, 0), ENOENT);
    memset(&fa, 0, sizeof fa);
    CHECK(syscall(469, AT_FDCWD, "/mnt/f", &fa, sizeof fa, 0) == 0);
    ERR(syscall(469, AT_FDCWD, "/mnt/f", &fa, 16, 0), EINVAL);
    ERR(syscall(469, AT_FDCWD, "/mnt/f", &fa, sizeof fa, 1), EINVAL);
    puts("file_attr ok");

    // listns (470)
    struct t_ns_id_req nreq;
    memset(&nreq, 0, sizeof nreq);
    nreq.size = sizeof nreq;
    uint64_t nids[32] = {0};
    long n = syscall(470, &nreq, nids, 32, 0);
    CHECK(n >= 8);
    // Pagination past first id.
    nreq.ns_id = nids[0];
    uint64_t pids[32] = {0};
    long pn = syscall(470, &nreq, pids, 32, 0);
    CHECK(pn == n - 1 && pids[0] == nids[1]);
    // Filter by MNT_NS.
    nreq.ns_id = 0;
    nreq.ns_type = T_MNT_NS;
    long mn = syscall(470, &nreq, nids, 32, 0);
    CHECK(mn >= 1);
    nreq.size = 8;
    ERR(syscall(470, &nreq, nids, 32, 0), EINVAL);
    nreq.size = sizeof nreq;
    ERR(syscall(470, &nreq, nids, 32, 1), EINVAL);
    puts("listns ok");

    // quotactl (179) and quotactl_fd (443)
    char qbuf[256] = {0};
    CHECK(syscall(SYS_quotactl, T_QCMD(0x800001, 0), NULL, 0, NULL) == 0);
    ERR(syscall(SYS_quotactl, T_QCMD(0x800004, 0), "/nonexistent", 0, qbuf), ENOENT);
    ERR(syscall(SYS_quotactl, T_QCMD(0x800004, 99), "/mnt/f", 0, qbuf), EINVAL);
    ERR(syscall(SYS_quotactl, T_QCMD(0x999999, 0), "/mnt/f", 0, qbuf), ENOTBLK);
    ERR(syscall(443, 99, T_QCMD(0x800004, 0), 0, qbuf), EBADF);
    ERR(syscall(443, fd, T_QCMD(0x800004, 0), 0, qbuf), ENOSYS);
    ERR(syscall(443, fd, T_QCMD(0x800001, 0), 0, NULL), ENOSYS);
    close(fd);
    puts("quota ok");

    puts("TEST PASS fsnsquota");
    return 0;
}
