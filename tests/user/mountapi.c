// The new mount API: fsopen/fsconfig/fsmount/move_mount (a detached tmpfs,
// written before it is attached), fsconfig errors and the context's
// message log, mount_setattr (RDONLY), open_tree (clone and plain),
// move_mount of attached mounts, fspick reconfiguration; tmpfs/devpts
// parameters, read-only detached and pivoted roots, mounts held by fds,
// superblock changes from a user namespace.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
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

static void put(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0 || write(fd, s, strlen(s)) < 0) printf("FAIL write %s errno=%d\n", path, errno);
    close(fd);
}

// Run `f` in a child; its exit status is the number of failures.
static void in_child(int (*f)(void)) {
    pid_t pid = fork();
    if (pid == 0) {
        setvbuf(stdout, 0, _IONBF, 0);
        _exit(f());
    }
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

// From a new user and mount namespace: the parent's tmpfs (superblock
// owned by the initial namespace) can't be remounted or reconfigured;
// a tmpfs mounted here can.
static int userns_child(void) {
    CHECK(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0);
    put("/proc/self/setgroups", "deny");
    put("/proc/self/uid_map", "0 0 1");
    put("/proc/self/gid_map", "0 0 1");
    CHECK(mount(0, "/m4", 0, MS_REMOUNT | MS_RDONLY, 0) == -1 && errno == EPERM);
    int pk = fspick(AT_FDCWD, "/m4", 0);
    CHECK(pk >= 0);
    CHECK(fsconfig(pk, SET_FLAG, "ro", 0, 0) == 0);
    CHECK(fsconfig(pk, CMD_RECONFIGURE, 0, 0, 0) == -1 && errno == EPERM);
    close(pk);
    CHECK(mount("own", "/m2", "tmpfs", 0, 0) == 0);
    CHECK(mount(0, "/m2", 0, MS_REMOUNT | MS_RDONLY, 0) == 0);
    CHECK(!writable("/m2/x") && errno == EROFS);
    return fails;
}

static long memfree_kb(void) {
    int fd = open("/proc/meminfo", O_RDONLY);
    char m[512];
    int n = read(fd, m, sizeof m - 1);
    close(fd);
    m[n > 0 ? n : 0] = 0;
    char *p = strstr(m, "MemFree:");
    return p ? atol(p + 8) : -1;
}

static void detached_rounds(int n) {
    for (int i = 0; i < n; i++) {
        int fs = fsopen("tmpfs", 1);
        CHECK(fs >= 0 && fsconfig(fs, SET_STRING, "size", "1m", 0) == 0);
        CHECK(fsconfig(fs, CMD_CREATE, 0, 0, 0) == 0);
        int mfd = fsmount(fs, 1, 0);
        CHECK(mfd >= 0);
        int f = openat(mfd, "f", O_CREAT | O_WRONLY, 0644);
        CHECK(f >= 0);
        close(f);
        close(mfd);
        close(fs);
    }
}

// Detached mounts made and dropped in a loop from a user namespace leave
// nothing behind (bookkeeping per detached mount and per tmpfs instance).
static int leak_child(void) {
    CHECK(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0);
    put("/proc/self/setgroups", "deny");
    put("/proc/self/uid_map", "0 0 1");
    put("/proc/self/gid_map", "0 0 1");
    detached_rounds(3000);
    long before = memfree_kb();
    detached_rounds(30000);
    long after = memfree_kb();
    if (before - after > 512) printf("leak: %ld kB\n", before - after);
    CHECK(before - after <= 512);
    return fails;
}

// After pivot_root into a read-only mount, the new root is read-only.
static int pivot_child(void) {
    CHECK(unshare(CLONE_NEWNS) == 0);
    CHECK(mount("pv", "/m2", "tmpfs", 0, 0) == 0);
    CHECK(mkdir("/m2/old", 0755) == 0);
    CHECK(mount(0, "/m2", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) == 0);
    CHECK(chdir("/m2") == 0);
    CHECK(syscall(SYS_pivot_root, ".", "old") == 0);
    CHECK(chdir("/") == 0);
    CHECK(!writable("/x") && errno == EROFS);
    CHECK(mkdir("/d", 0755) == -1 && errno == EROFS);
    return fails;
}

// Whether the /proc/self/mounts line for `target` contains `want`.
static int mount_line_has(const char *target, const char *want) {
    FILE *m = fopen("/proc/self/mounts", "r");
    char line[512], key[128];
    int found = 0;
    snprintf(key, sizeof key, " %s ", target);
    while (m && fgets(line, sizeof line, m))
        if (strstr(line, key) && strstr(line, want))
            found = 1;
    if (m)
        fclose(m);
    return found;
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
    // size and nr_blocks are tmpfs parameters: other filesystems refuse them.
    pk = fspick(AT_FDCWD, "/proc", 0);
    CHECK(pk >= 0);
    CHECK(fsconfig(pk, SET_STRING, "size", "1m", 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(pk, SET_STRING, "nr_blocks", "1m", 0) == -1 && errno == EINVAL);
    close(pk);
    printf("fspick ok\n");

    // Mounts held by fds: a plain open_tree fd names /m1, not a later bind
    // of the same directory on /m2; fchmod/fchown see the fd's mount.
    int p1 = open_tree(AT_FDCWD, "/m1", O_CLOEXEC);
    CHECK(p1 >= 0);
    CHECK(mount("/m1", "/m2", 0, MS_BIND, 0) == 0);
    int wf = open("/m1/held", O_CREAT | O_RDWR, 0644);
    CHECK(wf >= 0);
    // A file open for writing keeps its mount and superblock writable
    // (EBUSY), but not other mounts of the same directory.
    a = (struct attr){.set = ATTR_RDONLY};
    CHECK(mount_setattr(p1, "", AT_EMPTY_PATH, &a, sizeof a) == -1 && errno == EBUSY);
    CHECK(mount(0, "/m1", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) == -1 && errno == EBUSY);
    CHECK(mount(0, "/m2", 0, MS_REMOUNT | MS_RDONLY, 0) == -1 && errno == EBUSY);
    pk = fspick(AT_FDCWD, "/m2", 0);
    CHECK(pk >= 0 && fsconfig(pk, SET_FLAG, "ro", 0, 0) == 0);
    CHECK(fsconfig(pk, CMD_RECONFIGURE, 0, 0, 0) == -1 && errno == EBUSY);
    close(pk);
    CHECK(mount(0, "/m2", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) == 0);
    CHECK(!writable("/m2/z") && errno == EROFS);
    CHECK(mount(0, "/m2", 0, MS_REMOUNT | MS_BIND, 0) == 0);
    CHECK(mount_setattr(p1, "", AT_EMPTY_PATH, &a, sizeof a) == -1 && errno == EBUSY);
    close(wf);
    int rf = open("/m1/held", O_RDONLY);
    CHECK(rf >= 0);
    CHECK(mount_setattr(p1, "", AT_EMPTY_PATH, &a, sizeof a) == 0);
    CHECK(!writable("/m1/z") && errno == EROFS);
    CHECK(writable("/m2/z"));
    CHECK(fchmod(rf, 0600) == -1 && errno == EROFS);
    CHECK(fchown(rf, 0, 0) == -1 && errno == EROFS);
    a = (struct attr){.clr = ATTR_RDONLY};
    CHECK(mount_setattr(p1, "", AT_EMPTY_PATH, &a, sizeof a) == 0);
    CHECK(fchmod(rf, 0600) == 0);
    close(rf);
    CHECK(move_mount(p1, "", AT_FDCWD, "/m3", F_EMPTY_PATH) == 0);
    close(p1);
    CHECK(mounted(" /m2 ") && mounted("apitmp /m3 ") && !mounted("apitmp /m1 "));
    CHECK(umount("/m2") == 0 && mounted("apitmp /m3 ") && !mounted(" /m2 "));
    CHECK(umount("/m3") == 0 && !mounted(" /m3 "));
    printf("held ok\n");

    // Parameters are applied (tmpfs mode/uid/size) or refused.
    fs = fsopen("tmpfs", 1);
    CHECK(fsconfig(fs, SET_STRING, "mode", "999", 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(fs, SET_STRING, "size", "lots", 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(fs, SET_STRING, "nr_inodes", "-1", 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(fs, SET_STRING, "nr_inodes", "3", 0) == 0);
    CHECK(fsconfig(fs, SET_STRING, "mode", "0710", 0) == 0);
    CHECK(fsconfig(fs, SET_STRING, "uid", "1234", 0) == 0);
    CHECK(fsconfig(fs, SET_STRING, "gid", "55", 0) == 0);
    CHECK(fsconfig(fs, SET_STRING, "size", "8k", 0) == 0);
    CHECK(fsconfig(fs, CMD_CREATE, 0, 0, 0) == 0);
    mfd = fsmount(fs, 1, 0);
    CHECK(mfd >= 0);
    close(fs);
    struct stat st;
    CHECK(fstat(mfd, &st) == 0 && (st.st_mode & 07777) == 0710 && st.st_uid == 1234 &&
          st.st_gid == 55);
    struct statfs sf;
    CHECK(fstatfs(mfd, &sf) == 0 && sf.f_blocks * sf.f_bsize == 8192);
    CHECK(sf.f_files == 3 && sf.f_ffree == 2);
    f = openat(mfd, "big", O_CREAT | O_WRONLY, 0644);
    CHECK(f >= 0);
    CHECK(write(f, buf, 4096) == 4096 && write(f, buf, 4096) == 4096);
    CHECK(write(f, buf, 4096) == -1 && errno == ENOSPC);
    CHECK(ftruncate(f, 0) == 0 && write(f, buf, 4096) == 4096);
    close(f);
    // The root and two more: the third new inode is refused.
    CHECK(mkdirat(mfd, "d", 0755) == 0);
    CHECK(mkdirat(mfd, "e", 0755) == -1 && errno == ENOSPC);
    CHECK(symlinkat("big", mfd, "l") == -1 && errno == ENOSPC);
    CHECK(unlinkat(mfd, "d", AT_REMOVEDIR) == 0);
    fs = fsopen("devpts", 1);
    CHECK(fsconfig(fs, SET_STRING, "mode", "0600", 0) == 0);
    CHECK(fsconfig(fs, SET_STRING, "mode", "zz", 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(fs, SET_STRING, "ptmxmode", "0666", 0) == 0);
    close(fs);
    pk = fspick(mfd, "", 8);
    CHECK(pk >= 0);
    // Reconfiguring takes new limits, but not below current use.
    CHECK(fsconfig(pk, SET_STRING, "size", "1m", 0) == 0);
    CHECK(fsconfig(pk, SET_STRING, "nr_inodes", "10", 0) == 0);
    CHECK(fsconfig(pk, CMD_RECONFIGURE, 0, 0, 0) == 0);
    close(pk);
    CHECK(fstatfs(mfd, &sf) == 0 && sf.f_blocks * sf.f_bsize == 1 << 20 && sf.f_files == 10);
    pk = fspick(mfd, "", 8);
    CHECK(fsconfig(pk, SET_STRING, "nr_inodes", "1", 0) == 0);
    CHECK(fsconfig(pk, CMD_RECONFIGURE, 0, 0, 0) == -1 && errno == EINVAL);
    memset(buf, 0, sizeof buf);
    CHECK(read(pk, buf, sizeof buf) > 0 &&
          strcmp(buf, "e tmpfs: Too few inodes for current use\n") == 0);
    close(pk);
    printf("params ok\n");

    // A detached mount made read-only stays so for opens through its fd.
    a = (struct attr){.set = ATTR_RDONLY};
    CHECK(mount_setattr(mfd, "", AT_EMPTY_PATH, &a, sizeof a) == 0);
    CHECK(openat(mfd, "new", O_CREAT | O_WRONLY, 0644) == -1 && errno == EROFS);
    CHECK(mkdirat(mfd, "dir", 0755) == -1 && errno == EROFS);
    f = openat(mfd, "big", O_RDONLY);
    CHECK(f >= 0 && fchmod(f, 0600) == -1 && errno == EROFS);
    close(f);
    // ".." at a detached mount's root stays there.
    CHECK(openat(mfd, "../new", O_CREAT | O_WRONLY, 0644) == -1 && errno == EROFS);
    close(mfd);
    fs = fsopen("tmpfs", 1);
    CHECK(fsconfig(fs, CMD_CREATE, 0, 0, 0) == 0);
    mfd = fsmount(fs, 1, ATTR_RDONLY);
    close(fs);
    CHECK(openat(mfd, "new", O_CREAT | O_WRONLY, 0644) == -1 && errno == EROFS);
    // Attached: the mount at its target decides.
    CHECK(move_mount(mfd, "", AT_FDCWD, "/m2", F_EMPTY_PATH) == 0);
    CHECK(openat(mfd, "new", O_CREAT | O_WRONLY, 0644) == -1 && errno == EROFS);
    a = (struct attr){.clr = ATTR_RDONLY};
    CHECK(mount_setattr(AT_FDCWD, "/m2", 0, &a, sizeof a) == 0);
    f = openat(mfd, "new", O_CREAT | O_WRONLY, 0644);
    CHECK(f >= 0);
    close(f);
    CHECK(access("/m2/new", F_OK) == 0);
    close(mfd);
    // inode32 and inode64 by reconfiguration, shown in the mount table.
    for (int i = 0; i < 2; i++) {
        const char *flag = i ? "inode64" : "inode32";
        pk = fspick(AT_FDCWD, "/m2", 0);
        CHECK(fsconfig(pk, SET_FLAG, flag, 0, 0) == 0);
        CHECK(fsconfig(pk, CMD_RECONFIGURE, 0, 0, 0) == 0);
        close(pk);
        char want[32];
        snprintf(want, sizeof want, ",%s ", flag);
        CHECK(mount_line_has("/m2", want));
    }
    CHECK(umount("/m2") == 0);
    printf("detached ro ok\n");

    in_child(pivot_child);
    printf("pivot ro ok\n");
    in_child(userns_child);
    printf("sb owner ok\n");
    in_child(leak_child);
    printf("no leak ok\n");

    CHECK(umount("/m4") == 0);
    if (fails) return 1;
    printf("TEST PASS mountapi\n");
    return 0;
}
