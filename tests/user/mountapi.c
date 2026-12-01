// The new mount API: fsopen/fsconfig/fsmount/move_mount (a detached tmpfs,
// written before it is attached), fsconfig errors and the context's
// message log, mount_setattr (RDONLY), open_tree (clone and plain),
// move_mount of attached mounts, fspick reconfiguration.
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

static int fails;
#define CHECK(c)                                                                         \
    do {                                                                                 \
        if (!(c)) {                                                                      \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);        \
            fails++;                                                                     \
        }                                                                                \
    } while (0)

#define open_tree(d, p, f) syscall(428, d, p, f)
#define move_mount(a, b, c, d, f) syscall(429, a, b, c, d, f)
#define fsopen(n, f) syscall(430, n, f)
#define fsconfig(fd, c, k, v, a) syscall(431, fd, c, k, v, a)
#define fsmount(fd, f, a) syscall(432, fd, f, a)
#define fspick(d, p, f) syscall(433, d, p, f)
#define mount_setattr(d, p, f, a, s) syscall(442, d, p, f, a, s)

enum { SET_FLAG = 0, SET_STRING = 1, CMD_CREATE = 6, CMD_RECONFIGURE = 7 };
#define F_EMPTY_PATH 4
#define T_EMPTY_PATH 0x40
#define ATTR_RDONLY 1
struct attr { uint64_t set, clr, prop, userns; };

static char buf[8192];

static int mounted(const char *needle) {
    int fd = open("/proc/self/mounts", O_RDONLY);
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    return strstr(buf, needle) != 0;
}

static int writable(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd < 0) return 0;
    close(fd);
    unlink(path);
    return 1;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    for (const char *d = "/m1\0/m2\0/m3\0/m4\0"; *d; d += strlen(d) + 1) mkdir(d, 0755);

    // A tmpfs built, configured, written while detached, then attached.
    CHECK(fsopen("nosuchfs", 0) == -1 && errno == ENODEV);
    CHECK(fsopen("tmpfs", 2) == -1 && errno == EINVAL);
    int fs = fsopen("tmpfs", 1);
    CHECK(fs >= 0);
    CHECK(fsconfig(fs, SET_STRING, "source", "apitmp", 0) == 0);
    CHECK(fsconfig(fs, SET_STRING, "source", "again", 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(fs, SET_FLAG, "bogus", 0, 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(fs, SET_FLAG, 0, 0, 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(fs, 99, 0, 0, 0) == -1 && errno == EOPNOTSUPP);
    CHECK(fsconfig(fs, SET_STRING, "mode", "0755", 0) == 0);
    int n = read(fs, buf, sizeof buf - 1);
    CHECK(n > 0);
    buf[n > 0 ? n : 0] = 0;
    if (strcmp(buf, "e Multiple sources\n")) printf("log1: '%s'\n", buf);
    CHECK(strcmp(buf, "e Multiple sources\n") == 0);
    n = read(fs, buf, sizeof buf - 1);
    buf[n > 0 ? n : 0] = 0;
    if (strcmp(buf, "e tmpfs: Unknown parameter 'bogus'\n")) printf("log2: '%s'\n", buf);
    CHECK(strcmp(buf, "e tmpfs: Unknown parameter 'bogus'\n") == 0);
    CHECK(read(fs, buf, sizeof buf) == -1 && errno == ENODATA);
    CHECK(fsmount(fs, 0, 0) == -1);
    CHECK(fsconfig(fs, CMD_CREATE, 0, 0, 0) == 0);
    CHECK(fsconfig(fs, CMD_CREATE, 0, 0, 0) == -1 && errno == EBUSY);
    CHECK(fsmount(fs, 2, 0) == -1 && errno == EINVAL);
    int mfd = fsmount(fs, 1, 0);
    CHECK(mfd >= 0);
    close(fs);
    int f = openat(mfd, "made-detached", O_CREAT | O_WRONLY, 0644);
    CHECK(f >= 0);
    close(f);
    CHECK(!mounted("apitmp"));
    CHECK(fsconfig(1, SET_FLAG, "ro", 0, 0) == -1 && errno == EINVAL);
    CHECK(move_mount(mfd, "", AT_FDCWD, "/m1", F_EMPTY_PATH) == 0);
    CHECK(access("/m1/made-detached", F_OK) == 0);
    CHECK(mounted("apitmp /m1 tmpfs rw"));
    close(mfd);
    printf("fsmount ok\n");

    // mount_setattr: read-only and back.
    struct attr a = {.set = ATTR_RDONLY};
    CHECK(mount_setattr(AT_FDCWD, "/m1", 0, &a, 16) == -1 && errno == EINVAL);
    CHECK(mount_setattr(AT_FDCWD, "/m1", 0x80000000, &a, sizeof a) == -1 && errno == EINVAL);
    CHECK(mount_setattr(AT_FDCWD, "/m1", 0, &a, sizeof a) == 0);
    CHECK(!writable("/m1/x") && errno == EROFS);
    CHECK(mounted("apitmp /m1 tmpfs ro"));
    // Both set and cleared: set wins.
    a = (struct attr){.set = ATTR_RDONLY, .clr = ATTR_RDONLY};
    CHECK(mount_setattr(AT_FDCWD, "/m1", 0, &a, sizeof a) == 0);
    CHECK(mounted("apitmp /m1 tmpfs ro"));
    a = (struct attr){.clr = ATTR_RDONLY, .prop = MS_PRIVATE};
    CHECK(mount_setattr(AT_FDCWD, "/m1", 0, &a, sizeof a) == 0);
    CHECK(writable("/m1/x"));
    a = (struct attr){.prop = 12345};
    CHECK(mount_setattr(AT_FDCWD, "/m1", 0, &a, sizeof a) == -1 && errno == EINVAL);
    printf("setattr ok\n");

    // open_tree: a detached clone attached elsewhere, then moved by fd and
    // by path.
    CHECK(open_tree(AT_FDCWD, "/m1", 0x40000000) == -1 && errno == EINVAL);
    int t = open_tree(AT_FDCWD, "/m1", 1 | O_CLOEXEC);
    CHECK(t >= 0);
    CHECK(move_mount(t, "", AT_FDCWD, "/m2", F_EMPTY_PATH) == 0);
    close(t);
    CHECK(access("/m2/made-detached", F_OK) == 0);
    CHECK(mounted(" /m2 "));
    int p = open_tree(AT_FDCWD, "/m2", O_CLOEXEC);
    CHECK(p >= 0);
    CHECK(move_mount(p, "", AT_FDCWD, "/m3", F_EMPTY_PATH) == 0);
    close(p);
    CHECK(!mounted(" /m2 ") && mounted(" /m3 "));
    CHECK(access("/m3/made-detached", F_OK) == 0);
    int d = open("/m4", O_PATH | O_DIRECTORY);
    CHECK(move_mount(AT_FDCWD, "/m3", d, "", T_EMPTY_PATH) == 0);
    close(d);
    CHECK(!mounted(" /m3 ") && mounted(" /m4 "));
    CHECK(move_mount(AT_FDCWD, "/m4/made-detached", AT_FDCWD, "/m3", 0) == -1 && errno == EINVAL);
    CHECK(move_mount(AT_FDCWD, "/m4", AT_FDCWD, "/m3", 0x80000000) == -1 && errno == EINVAL);
    printf("open_tree ok\n");

    // fspick: reconfigure the filesystem read-only and back.
    CHECK(fspick(AT_FDCWD, "/m2", 0) == -1 && errno == EINVAL);
    int pk = fspick(AT_FDCWD, "/m1", 1);
    CHECK(pk >= 0);
    CHECK(fsconfig(pk, CMD_CREATE, 0, 0, 0) == -1 && errno == EBUSY);
    CHECK(fsconfig(pk, SET_FLAG, "ro", 0, 0) == 0);
    CHECK(fsconfig(pk, CMD_RECONFIGURE, 0, 0, 0) == 0);
    CHECK(!writable("/m1/y") && errno == EROFS);
    CHECK(fsconfig(pk, SET_FLAG, "rw", 0, 0) == 0);
    CHECK(fsconfig(pk, CMD_RECONFIGURE, 0, 0, 0) == 0);
    CHECK(writable("/m1/y"));
    close(pk);
    printf("fspick ok\n");

    CHECK(umount("/m4") == 0 && umount("/m1") == 0);
    if (fails) return 1;
    printf("TEST PASS mountapi\n");
    return 0;
}
