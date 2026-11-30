// sysfs as root: statfs reports SYSFS_MAGIC; the tree can't be changed
// (write opens and file creation EACCES, other namespace changes EPERM,
// truncation a no-op), while chmod/chown/utimes work, as on Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)
#define ERR(x, e) CHECK((x) == -1 && errno == (e))

static int slurp(const char *p, char *b, int n) {
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    int r = read(fd, b, n - 1);
    close(fd);
    if (r >= 0) b[r] = 0;
    return r;
}

static void check_mount(const char *m) {
    char p[256], a[64], b[64];
    struct statfs f;
    CHECK(statfs(m, &f) == 0 && f.f_type == 0x62656572 && f.f_blocks == 0 && f.f_namelen == 255);
    snprintf(p, sizeof p, "%s/devices/system/cpu/online", m);
    CHECK(statfs(p, &f) == 0 && f.f_type == 0x62656572);
    int fd = open(p, O_RDONLY);
    CHECK(fd >= 0 && fstatfs(fd, &f) == 0 && f.f_type == 0x62656572);
    close(fd);
    struct stat st;
    CHECK(stat(m, &st) == 0 && (st.st_mode & 07777) == 0555);
    snprintf(a, sizeof a, "%s/devices", m);
    CHECK(stat(a, &st) == 0 && (st.st_mode & 07777) == 0755);
    CHECK(stat(p, &st) == 0 && (st.st_mode & 07777) == 0444 && st.st_size == 4096);

    CHECK(slurp(p, a, sizeof a) > 0);
    ERR(open(p, O_WRONLY), EACCES);
    ERR(open(p, O_RDWR), EACCES);
    CHECK(truncate(p, 0) == 0);
    fd = open(p, O_RDONLY | O_TRUNC);
    CHECK(fd >= 0);
    close(fd);
    CHECK(slurp(p, b, sizeof b) > 0 && strcmp(a, b) == 0);

    char q[256], r[256];
    snprintf(q, sizeof q, "%s/devices/system/cpu/newfile", m);
    ERR(open(q, O_WRONLY | O_CREAT, 0644), EACCES);
    ERR(mknod(q, S_IFIFO | 0644, 0), EPERM);
    ERR(mkdir(q, 0755), EPERM);
    snprintf(r, sizeof r, "%s/newdir", m);
    ERR(mkdir(r, 0755), EPERM);
    ERR(symlink("x", q), EPERM);
    ERR(link(p, q), EPERM);
    ERR(rename(p, q), EPERM);
    ERR(unlink(p), EPERM);
    snprintf(r, sizeof r, "%s/devices/system/node", m);
    ERR(rmdir(r), EPERM);
    ERR(setxattr(p, "user.x", "1", 1, 0), EOPNOTSUPP);
    CHECK(access(p, F_OK) == 0 && access(r, F_OK) == 0 && access(q, F_OK) == -1);

    // Metadata changes are allowed.
    CHECK(chmod(p, 0400) == 0 && stat(p, &st) == 0 && (st.st_mode & 07777) == 0400);
    CHECK(chown(p, 1, 1) == 0 && stat(p, &st) == 0 && st.st_uid == 1);
    CHECK(utimensat(AT_FDCWD, p, 0, 0) == 0);
    // Restore: on Linux every sysfs mount shares the same nodes.
    CHECK(chmod(p, 0444) == 0 && chown(p, 0, 0) == 0);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    mkdir("/s1", 0755);
    mkdir("/s2", 0755);
    CHECK(mount("sysfs", "/s1", "sysfs", 0, 0) == 0);
    CHECK(mount("sysfs", "/s2", "sysfs", 0, 0) == 0);
    check_mount("/s1");
    check_mount("/s2");
    struct statfs f;
    if (statfs("/sys", &f) == 0 && f.f_type != 0x62656572) {
        // Lynux mounts /sys at boot; the reference may leave it empty.
        struct stat st;
        CHECK(stat("/sys/devices", &st) != 0);
    }
    if (fails == 0) printf("TEST PASS sysfs-ro\n");
    return fails != 0;
}
