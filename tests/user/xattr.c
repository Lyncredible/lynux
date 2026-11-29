// Extended attributes on the filesystem containing DIR (tmpfs, ext2/3).
// Usage: xattr DIR [check]  -- "check" verifies attributes left by a previous run.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static char path[512], keep[512];

static int has(const char *list, ssize_t n, const char *name) {
    for (const char *p = list; p < list + n; p += strlen(p) + 1)
        if (!strcmp(p, name)) return 1;
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    CHECK(argc >= 2);
    snprintf(path, sizeof path, "%s/xattr-file", argv[1]);
    snprintf(keep, sizeof keep, "%s/xattr-keep", argv[1]);
    char buf[4096];
    if (argc > 2 && !strcmp(argv[2], "enospc")) {
        // Disk full: moving hx2's in-inode attribute to a block fails, and
        // the original must survive.
        char hx[512];
        snprintf(hx, sizeof hx, "%s/hx2", argv[1]);
        CHECK(getxattr(hx, "user.inode2", buf, sizeof buf) == 6 && !memcmp(buf, "small2", 6));
        // Keep the inode cached and force a write-back after the failure.
        int hfd = open(hx, O_RDONLY);
        CHECK(hfd >= 0);
        memset(buf, 'v', 200);
        CHECK(setxattr(hx, "user.more", buf, 200, 0) == -1 && errno == ENOSPC);
        CHECK(fgetxattr(hfd, "user.inode2", buf, sizeof buf) == 6 && !memcmp(buf, "small2", 6));
        CHECK(fchmod(hfd, 0640) == 0);
        close(hfd);
        CHECK(getxattr(hx, "user.inode2", buf, sizeof buf) == 6 && !memcmp(buf, "small2", 6));
        CHECK(getxattr(hx, "user.more", buf, sizeof buf) == -1 && errno == ENODATA);
        printf("TEST PASS xattr-enospc\n");
        return 0;
    }
    if (argc > 2 && !strcmp(argv[2], "host")) {
        // Made by host debugfs: user.inode in the inode body, user.blockattr in a block.
        char hx[512];
        snprintf(hx, sizeof hx, "%s/hx", argv[1]);
        CHECK(getxattr(hx, "user.inode", buf, sizeof buf) == 5 && !memcmp(buf, "small", 5));
        CHECK(getxattr(hx, "user.blockattr", buf, sizeof buf) == 300 && buf[299] == 'B');
        ssize_t n = listxattr(hx, buf, sizeof buf);
        CHECK(has(buf, n, "user.inode") && has(buf, n, "user.blockattr"));
        // Modify: in-body attributes move to the block.
        CHECK(setxattr(hx, "user.added", "lynux", 5, 0) == 0);
        CHECK(removexattr(hx, "user.inode") == 0);
        CHECK(getxattr(hx, "user.blockattr", buf, sizeof buf) == 300);
        printf("TEST PASS xattr-host\n");
        return 0;
    }
    if (argc > 2) {
        // Left by the previous boot: survives remount/reboot.
        CHECK(getxattr(keep, "user.keep", buf, sizeof buf) == 9 && !memcmp(buf, "persisted", 9));
        CHECK(getuid() != 0 || getxattr(keep, "trusted.t", buf, sizeof buf) == 3);
        printf("TEST PASS xattr-check\n");
        return 0;
    }
    unlink(path);
    int fd = open(path, O_CREAT | O_RDWR, 0644);
    CHECK(fd >= 0);
    // Absent, set, size query, get, too-small buffer.
    CHECK(getxattr(path, "user.a", buf, sizeof buf) == -1 && errno == ENODATA);
    CHECK(listxattr(path, buf, sizeof buf) == 0);
    CHECK(setxattr(path, "user.a", "hello", 5, 0) == 0);
    CHECK(getxattr(path, "user.a", NULL, 0) == 5);
    CHECK(getxattr(path, "user.a", buf, sizeof buf) == 5 && !memcmp(buf, "hello", 5));
    CHECK(getxattr(path, "user.a", buf, 2) == -1 && errno == ERANGE);
    // CREATE / REPLACE.
    CHECK(setxattr(path, "user.a", "x", 1, XATTR_CREATE) == -1 && errno == EEXIST);
    CHECK(setxattr(path, "user.b", "x", 1, XATTR_REPLACE) == -1 && errno == ENODATA);
    CHECK(setxattr(path, "user.a", "replaced!", 9, XATTR_REPLACE) == 0);
    CHECK(fgetxattr(fd, "user.a", buf, sizeof buf) == 9 && !memcmp(buf, "replaced!", 9));
    // Empty value, other namespaces, fd variants.
    CHECK(fsetxattr(fd, "user.empty", "", 0, 0) == 0 && getxattr(path, "user.empty", buf, sizeof buf) == 0);
    int root = getuid() == 0; // trusted.* / security.* need privileges
    if (root) {
        CHECK(setxattr(path, "trusted.t", "abc", 3, 0) == 0);
        CHECK(setxattr(path, "security.s", "sec", 3, 0) == 0);
    }
    // Bad names.
    CHECK(setxattr(path, "bogus.x", "x", 1, 0) == -1 && errno == EOPNOTSUPP);
    CHECK(setxattr(path, "user.", "x", 1, 0) == -1 && errno == EINVAL);
    char longname[300] = "user.";
    memset(longname + 5, 'n', 260);
    CHECK(setxattr(path, longname, "x", 1, 0) == -1 && errno == ERANGE);
    CHECK(setxattr(path, "user.big", buf, 65537, 0) == -1 && errno == E2BIG);
    // List.
    ssize_t n = listxattr(path, buf, sizeof buf);
    CHECK(n > 0 && has(buf, n, "user.a") && has(buf, n, "user.empty"));
    CHECK(!root || (has(buf, n, "trusted.t") && has(buf, n, "security.s")));
    CHECK(listxattr(path, NULL, 0) == n);
    CHECK(listxattr(path, buf, 3) == -1 && errno == ERANGE);
    // Many attributes, larger values (still within one 1 KiB ext2 block).
    for (int i = 0; i < 10; i++) {
        char nm[32], v[40];
        snprintf(nm, sizeof nm, "user.k%d", i);
        memset(v, 'a' + i, sizeof v);
        CHECK(setxattr(path, nm, v, sizeof v, 0) == 0);
    }
    CHECK(getxattr(path, "user.k7", buf, sizeof buf) == 40 && buf[0] == 'h');
    // Remove.
    CHECK(removexattr(path, "user.k3") == 0);
    CHECK(removexattr(path, "user.k3") == -1 && errno == ENODATA);
    CHECK(getxattr(path, "user.k3", buf, sizeof buf) == -1 && errno == ENODATA);
    CHECK(fremovexattr(fd, "user.k4") == 0);
    // Directories; user.* refused on symlinks (lsetxattr), allowed through them.
    CHECK(setxattr(argv[1], "user.dir", "d", 1, 0) == 0 && removexattr(argv[1], "user.dir") == 0);
    char link[512];
    snprintf(link, sizeof link, "%s/xattr-link", argv[1]);
    unlink(link);
    CHECK(symlink("xattr-file", link) == 0);
    CHECK(lsetxattr(link, "user.l", "x", 1, 0) == -1 && errno == EPERM);
    CHECK(getxattr(link, "user.a", buf, sizeof buf) == 9);
    CHECK(lgetxattr(link, "user.a", buf, sizeof buf) == -1 && errno == ENODATA);
    // Removing everything; then delete the file (frees any xattr block).
    n = listxattr(path, buf, sizeof buf);
    for (char *p = buf; p < buf + n; p += strlen(p) + 1) CHECK(removexattr(path, p) == 0);
    CHECK(listxattr(path, buf, sizeof buf) == 0);
    CHECK(setxattr(path, "user.again", "1", 1, 0) == 0);
    close(fd);
    CHECK(unlink(path) == 0 && unlink(link) == 0);
    // Leave one file with attributes for later checks.
    unlink(keep);
    fd = open(keep, O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0 && write(fd, "k\n", 2) == 2);
    close(fd);
    CHECK(setxattr(keep, "user.keep", "persisted", 9, 0) == 0);
    CHECK(!root || setxattr(keep, "trusted.t", "xyz", 3, 0) == 0);
    printf("TEST PASS xattr\n");
    return 0;
}
