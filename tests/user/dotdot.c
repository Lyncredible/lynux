// ".." from the root of a mount goes by the mount, not by the directory it
// shows: binds share theirs, and one that was unmounted has nothing above.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <linux/openat2.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define D "/tmp/dd"

static void res(const char *what, long r) {
    printf("%s: %s\n", what, r < 0 ? strerrorname_np(errno) : "ok");
    fflush(stdout);
}

static void touch(const char *p) { close(open(p, O_CREAT | O_WRONLY, 0644)); }

static long up2(int d, const char *p, unsigned long resolve) {
    struct open_how h = {.resolve = resolve};
    return syscall(SYS_openat2, d, p, &h, sizeof h);
}

// What ".." and "../.." of `d` show: names of the files marking each place.
static void see(const char *what, int d) {
    static const char *const m[] = {"in-src", "in-top", "in-jail", "in-data"};
    char p[64];
    printf("%s:", what);
    for (int up = 0; up < 3; up++) {
        printf(" [");
        for (int i = 0; i < 4; i++) {
            snprintf(p, sizeof p, "%s%s", up == 2 ? "../../" : up ? "../" : "", m[i]);
            if (faccessat(d, p, F_OK, 0) == 0)
                printf(" %s", m[i]);
        }
        printf(" ]");
    }
    long r = up2(d, "..", RESOLVE_NO_XDEV);
    printf(" xdev %s", r < 0 ? strerrorname_np(errno) : "ok");
    r = up2(d, "..", RESOLVE_BENEATH);
    printf(" beneath %s\n", r < 0 ? strerrorname_np(errno) : "ok");
    fflush(stdout);
}

#define CHILD(body)                                                                     \
    if (fork() == 0) {                                                                  \
        unshare(CLONE_NEWNS);                                                           \
        body;                                                                           \
        fflush(stdout);                                                                 \
        _exit(0);                                                                       \
    }                                                                                   \
    wait(NULL)

int main(void) {
    mkdir(D, 0755);
    mount("t", D, "tmpfs", 0, NULL);
    mount(NULL, D, NULL, MS_PRIVATE, NULL);
    mkdir(D "/src", 0755);
    mkdir(D "/src/data", 0755);
    mkdir(D "/src/data/sub", 0755);
    mkdir(D "/jail", 0755);
    mkdir(D "/jail/d", 0755);
    mkdir(D "/jail/e", 0755);
    mkdir(D "/jail/old", 0755);
    touch(D "/in-top");
    touch(D "/src/in-src");
    touch(D "/src/data/in-data");
    touch(D "/jail/in-jail");

    CHILD(
        res("bind", mount(D "/src/data", D "/jail/d", NULL, MS_BIND, NULL));
        chdir(D "/jail/d"); see("in the bind", AT_FDCWD);
        chdir(D "/src/data"); see("in the source", AT_FDCWD);
        chdir(D "/src/data/sub"); see("below the source", AT_FDCWD);
        chdir(D "/jail/d/sub"); see("below the bind", AT_FDCWD));
    CHILD(
        mount(D "/src/data", D "/jail/d", NULL, MS_BIND, NULL);
        chroot(D "/jail"); chdir("/d");
        see("jailed", AT_FDCWD);
        int fd = open("/d/sub", O_PATH);
        res("umount", umount2("/d", MNT_DETACH));
        see("unmounted", AT_FDCWD);
        see("unmounted, below", fd);
        res("up", chdir(".."));
        see("still", AT_FDCWD);
        res("far", open("../../../../etc", O_PATH)));
    CHILD(
        mount(D "/src/data", D "/jail/d", NULL, MS_BIND, NULL);
        mount(D "/src/data", D "/jail/e", NULL, MS_BIND, NULL);
        chroot(D "/jail"); chdir("/e");
        umount2("/e", MNT_DETACH);
        see("unmounted, another left", AT_FDCWD));
    CHILD(
        mount(D "/jail", D "/jail", NULL, MS_BIND, NULL);
        chdir(D "/jail"); see("bound on itself", AT_FDCWD);
        chdir(D "/jail/d"); see("below that", AT_FDCWD);
        res("again", mount(D "/jail", D "/jail", NULL, MS_BIND, NULL));
        chdir(D "/jail"); see("twice", AT_FDCWD);
        chdir(D "/jail/d");
        res("within it", up2(AT_FDCWD, "../e", RESOLVE_NO_XDEV));
        mknod("null", S_IFCHR | 0666, 1 << 8 | 3);
        res("nodev", mount(NULL, D "/jail", NULL, MS_REMOUNT | MS_BIND | MS_NODEV, NULL));
        res("device", open(D "/jail/d/null", O_RDONLY));
        res("device by ..", open("../../jail/d/null", O_RDONLY));
        unlink("null"));
    CHILD(
        int fd = syscall(SYS_open_tree, AT_FDCWD, D "/src/data", OPEN_TREE_CLONE);
        see("detached", fd);
        res("attach", syscall(SYS_move_mount, fd, "", AT_FDCWD, D "/jail/d", MOVE_MOUNT_F_EMPTY_PATH));
        see("attached", fd);
        char b[256];
        fchdir(fd); chdir("..");
        res("cwd", getcwd(b, sizeof b) ? 0 : -1);
        printf("cwd is: %s\n", b));
    CHILD(
        mount(D "/src/data", D "/jail/d", NULL, MS_BIND, NULL);
        int fd = open(D "/jail/d", O_PATH);
        unshare(CLONE_NEWNS);
        see("of the old namespace", fd);
        res("umount here", umount2(D "/jail/d", MNT_DETACH));
        see("of the old, still", fd));
    CHILD(
        mount(D "/src/data", D "/jail/d", NULL, MS_BIND, NULL);
        chdir(D "/jail/d");
        res("move", mount(D "/jail/d", D "/jail/e", NULL, MS_MOVE, NULL));
        see("moved", AT_FDCWD));
    CHILD(
        mount("p", "/proc", "proc", 0, NULL);
        chdir("/proc");
        res("proc over proc", open("../tmp", O_PATH)));
    CHILD(
        mount(D "/src/data", D "/jail/d", NULL, MS_BIND, NULL);
        mount(D "/jail", D "/jail", NULL, MS_BIND | MS_REC, NULL);
        chdir(D "/jail");
        int old = open("/", O_PATH);
        res("pivot", syscall(SYS_pivot_root, ".", "old"));
        chdir("/d"); see("pivoted", AT_FDCWD);
        res("umount old", umount2("/old", MNT_DETACH));
        see("pivoted, alone", AT_FDCWD);
        res("old root up", openat(old, "../tmp", O_PATH)));
    // Moved out from under a bind's root: no way up.
    CHILD(
        mount(D "/src/data", D "/jail/d", NULL, MS_BIND, NULL);
        chroot(D "/jail");
        mkdir("/d/a", 0755); mkdir("/d/a/x", 0755); mkdir("/d/a/x/y", 0755);
        res("bind a", mount("/d/a", "/e", NULL, MS_BIND, NULL));
        chdir("/e/x"); see("in it", AT_FDCWD);
        int y = open("y", O_PATH);
        res("move out", rename("/d/a/x", "/d/x"));
        see("moved out", AT_FDCWD);
        see("moved out, below", y);
        res("up", chdir(".."));
        res("far up", open("../../in-src", O_RDONLY));
        res("inside", open("y", O_PATH));
        res("move back", rename("/d/x", "/d/a/x"));
        see("back", AT_FDCWD);
        rmdir("/d/a/x/y"); rmdir("/d/a/x"); rmdir("/d/a"));
    // Renames and links stay on one mount.
    CHILD(
        mount(D "/src/data", D "/jail/d", NULL, MS_BIND, NULL);
        touch(D "/jail/d/f");
        res("rename to another", rename(D "/jail/d/f", D "/src/f"));
        res("to the source", rename(D "/jail/d/f", D "/src/data/g"));
        res("within", rename(D "/jail/d/f", D "/jail/d/g"));
        res("link to another", link(D "/jail/d/g", D "/src/g"));
        res("link over", link(D "/jail/d/g", D "/src/in-src"));
        res("link within", link(D "/jail/d/g", D "/jail/d/h"));
        int fd = open(D "/jail/d/g", O_RDONLY);
        chdir(D "/jail/d");
        res("link by fd", linkat(fd, "", AT_FDCWD, "i", AT_EMPTY_PATH));
        res("link by fd to another", linkat(fd, "", AT_FDCWD, D "/src/i", AT_EMPTY_PATH));
        int t = open(D "/jail/d", O_TMPFILE | O_RDWR, 0644);
        char p[64];
        mount("p", "/proc", "proc", 0, NULL);
        snprintf(p, sizeof p, "/proc/self/fd/%d", t);
        res("link by /proc", linkat(AT_FDCWD, p, AT_FDCWD, "j", AT_SYMLINK_FOLLOW));
        unlink("g"); unlink("h"); unlink("i"); unlink("j"));
    umount2(D, MNT_DETACH);
    puts("TEST PASS dotdot");
    return 0;
}
