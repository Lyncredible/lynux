// Mount writer accounting follows the opened mount, even after move,
// detach, namespace changes and overmounts.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define A "/tmp/mw-a"
#define B "/tmp/mw-b"

static const char *status(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static void readonly(const char *where, int fd) {
    struct mount_attr a = { .attr_set = MOUNT_ATTR_RDONLY };
    long r = syscall(SYS_mount_setattr, fd, "", AT_EMPTY_PATH, &a, sizeof a);
    printf("%s: %s\n", where, status(r));
    if (r == 0) {
        a.attr_set = 0;
        a.attr_clr = MOUNT_ATTR_RDONLY;
        if (syscall(SYS_mount_setattr, fd, "", AT_EMPTY_PATH, &a, sizeof a)) _exit(1);
    }
}

int main(void) {
    setbuf(stdout, NULL);
    if (mkdir(A, 0755) || mkdir(B, 0755) || mount("tmpfs", A, "tmpfs", 0, NULL)) return 1;
    int a = open(A, O_PATH);
    int f = open(A "/file", O_CREAT | O_WRONLY, 0644);
    if (a < 0 || f < 0) return 1;
    readonly("writer", a);
    if (mount(A, B, NULL, MS_BIND, NULL)) return 1;
    int b = open(B, O_PATH);
    readonly("bind", b);
    if (mount("tmpfs", A, "tmpfs", 0, NULL)) return 1;
    int top = open(A, O_PATH);
    readonly("overmount", top);
    readonly("covered", a);
    close(top);
    if (umount(A) || umount2(B, MNT_DETACH)) return 1;
    close(b);
    if (mount(A, B, NULL, MS_MOVE, NULL)) return 1;
    readonly("moved", a);
    printf("moved bind remount: %s\n", status(mount(NULL, B, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL)));
    if (mount("tmpfs", A, "tmpfs", 0, NULL)) return 1;
    int replacement = open(A, O_PATH);
    readonly("old name", replacement);
    int tree = syscall(SYS_open_tree, AT_FDCWD, A, OPEN_TREE_CLONE);
    if (tree < 0) return 1;
    int w = openat(tree, "detached", O_WRONLY | O_CREAT, 0644);
    if (w < 0) return 1;
    readonly("detached writer", tree);
    readonly("source of clone", replacement);
    if (mkdir("/tmp/mw-c", 0755) ||
        syscall(SYS_move_mount, tree, "", AT_FDCWD, "/tmp/mw-c", MOVE_MOUNT_F_EMPTY_PATH)) return 1;
    readonly("attached writer", tree);
    close(w);
    readonly("attached closed", tree);
    close(tree);
    close(replacement);
    if (unshare(CLONE_NEWNS)) return 1;
    int copy = open(B, O_PATH);
    readonly("copied mount", copy);
    printf("copied superblock: %s\n", status(mount(NULL, B, NULL, MS_REMOUNT | MS_RDONLY, NULL)));
    close(f);
    readonly("closed", copy);
    puts("TEST PASS mntwriters");
    return 0;
}
