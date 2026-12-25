// Mount flags that must hold however a file or mount is reached: after a
// chroot or unmount, through descriptors and /proc/self/fd, on binds and
// detached copies made in a user namespace, and across pivot_root.
// Expected output recorded on Linux 7.0.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <linux/openat2.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

int mount(const char *, const char *, const char *, unsigned long, const void *);
int umount2(const char *, int);
#define MS_RDONLY 1
#define MS_NOSUID 2
#define MS_NODEV 4
#define MS_NOEXEC 8
#define MS_REMOUNT 32
#define MS_NOSYMFOLLOW 256
#define MS_NOATIME 1024
#define MS_BIND 4096
#define MS_REC 16384
#define MS_PRIVATE (1 << 18)
#define MNT_DETACH 2
#define M "/tmp/ml"
#define N "/tmp/mm"

static void res(const char *what, long r) {
    printf("%s: %s\n", what, r < 0 ? strerrorname_np(errno) : "ok");
}
static void fill(const char *at) {
    char p[80], buf[4096];
    snprintf(p, sizeof p, "%s/prog", at);
    int s = open("/proc/self/exe", O_RDONLY), d = open(p, O_CREAT | O_WRONLY, 0755), n;
    while ((n = read(s, buf, sizeof buf)) > 0)
        write(d, buf, n);
    close(s);
    close(d);
    snprintf(p, sizeof p, "%s/null", at);
    mknod(p, S_IFCHR | 0666, makedev(1, 3));
    snprintf(p, sizeof p, "%s/link", at);
    symlink("prog", p);
    snprintf(p, sizeof p, "%s/d", at);
    mkdir(p, 0755);
}
static void map(const char *what, int fd) {
    void *p = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    printf("%s mmap exec: %s\n", what, p == MAP_FAILED ? strerrorname_np(errno) : "ok");
}
static void run(const char *what, int dir, const char *p, int fl) {
    pid_t c = fork();
    if (c == 0) {
        char *a[] = {"prog", "x", NULL}, *e[] = {NULL};
        execveat(dir, p, a, e, fl);
        _exit(errno);
    }
    int st;
    waitpid(c, &st, 0);
    errno = WEXITSTATUS(st);
    printf("%s exec: %s\n", what, errno ? strerrorname_np(errno) : "ok");
}
// Every way to use an open program, and an open directory.
static void uses(const char *what, int fd, int dir) {
    char b[80], self[40];
    map(what, fd);
    run(what, fd, "", AT_EMPTY_PATH);
    printf("%s faccessat: %s\n", what, syscall(SYS_faccessat2, fd, "", X_OK, AT_EMPTY_PATH) < 0 ? strerrorname_np(errno) : "ok");
    snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
    if (access("/proc/self", F_OK) == 0) {
        int r = open(self, O_RDONLY);
        snprintf(b, sizeof b, "%s reopened", what);
        map(b, r);
        close(r);
        snprintf(b, sizeof b, "%s by /proc", what);
        run(b, AT_FDCWD, self, 0);
    }
    if (dir < 0)
        return;
    snprintf(b, sizeof b, "%s below dir", what);
    run(b, dir, "prog", 0);
    int f = openat(dir, "prog", O_RDONLY);
    map(b, f);
    close(f);
    snprintf(b, sizeof b, "%s d/..", what);
    run(b, dir, "d/../prog", 0);
    f = openat(dir, "null", O_RDONLY);
    printf("%s device: %s\n", what, f < 0 ? strerrorname_np(errno) : "ok");
    close(f);
    struct statfs s;
    fstatfs(fd, &s);
    printf("%s statfs %lx\n", what, (long)s.f_flags);
}
#define CHILD(body) do { fflush(stdout); pid_t c_ = fork(); if (!c_) { body; fflush(stdout); _exit(0); } waitpid(c_, NULL, 0); } while (0)

static int setattr(int fd, const char *p, unsigned long set, unsigned long clr) {
    struct mount_attr a = {.attr_set = set, .attr_clr = clr};
    return syscall(SYS_mount_setattr, fd, p, *p ? 0 : AT_EMPTY_PATH, &a, sizeof a);
}
static int remount(const char *p, unsigned long f) {
    return mount(NULL, p, NULL, MS_REMOUNT | MS_BIND | f, NULL);
}

static void put(const char *p, const char *v) {
    int fd = open(p, O_WRONLY);
    write(fd, v, strlen(v));
    close(fd);
}
// A user namespace with ID 0 mapped, and a mount namespace.
static int newuser(void) {
    int r = unshare(CLONE_NEWUSER | CLONE_NEWNS);
    put("/proc/self/setgroups", "deny");
    put("/proc/self/uid_map", "0 0 1");
    put("/proc/self/gid_map", "0 0 1");
    return r;
}

int main(int argc, char **argv) {
    if (argc > 1)
        return 0;
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("start");
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    mkdir(M, 0755);
    mkdir(N, 0755);
    mount("t", M, "tmpfs", MS_NOEXEC | MS_NODEV, "size=16m");
    mount("t", N, "tmpfs", 0, "size=16m");
    fill(M);
    fill(N);
    int x = open(M "/prog", O_RDONLY), xd = open(M, O_RDONLY | O_DIRECTORY);
    int p = open(N "/prog", O_RDONLY), pd = open(N, O_RDONLY | O_DIRECTORY);
    int mf = memfd_create("m", 0);
    ftruncate(mf, 4096);

    uses("noexec", x, xd);
    uses("plain", p, pd);
    map("memfd", mf);
    struct statfs s;
    fstatfs(mf, &s);
    printf("memfd statfs %lx\n", (long)s.f_flags);
    int pp[2];
    pipe(pp);
    fstatfs(pp[0], &s);
    printf("pipe statfs %lx\n", (long)s.f_flags);
    CHILD(chroot(N); uses("noexec in a plain root", x, xd));
    CHILD(chroot(M); uses("plain in a noexec root", p, pd); map("memfd in a noexec root", mf));
    CHILD(chdir(M); chroot(N); run("cwd outside", AT_FDCWD, "prog", 0); run("cwd outside, link", AT_FDCWD, "link", 0));
    // The descriptor's own bits given by the caller mean nothing.
    void *q = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | 1 << 28, p, 0);
    res("mprotect after 1<<28", mprotect(q, 4096, PROT_READ | PROT_EXEC));
    q = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | 1 << 28, x, 0);
    res("noexec mprotect after 1<<28", mprotect(q, 4096, PROT_READ | PROT_EXEC));

    // Changes reach open files.
    remount(N, MS_NOEXEC);
    uses("remounted noexec", p, pd);
    remount(N, 0);
    uses("remounted plain", p, pd);

    // Binds of mounts reached through descriptors.
    CHILD(
        unshare(CLONE_NEWNS);
        int t = syscall(SYS_open_tree, AT_FDCWD, M, OPEN_TREE_CLONE);
        mkdir(N "/a", 0755);
        mkdir(N "/b", 0755);
        int dp = openat(t, "prog", O_RDONLY);
        uses("detached", dp, t);
        res("attach", syscall(SYS_move_mount, t, "", AT_FDCWD, N "/a", MOVE_MOUNT_F_EMPTY_PATH));
        uses("attached", dp, t);
        char self[40];
        snprintf(self, sizeof self, "/proc/self/fd/%d", t);
        res("bind by /proc", mount(self, N "/b", NULL, MS_BIND, NULL));
        run("bind by /proc", AT_FDCWD, N "/b/prog", 0);
        snprintf(self, sizeof self, "/proc/self/fd/%d/d/..", t);
        umount2(N "/b", 0);
        fchdir(t);
        close(t);
        res("bind .", mount(".", N "/b", NULL, MS_BIND, NULL));
        run("bind .", AT_FDCWD, N "/b/prog", 0);
        run("cwd in it", AT_FDCWD, "prog", 0);
        umount2(N "/a", MNT_DETACH);
        uses("unmounted", dp, -1);
        run("unmounted cwd", AT_FDCWD, "prog", 0));

    // In a user namespace the flags of inherited mounts are locked, on
    // copies too.
    mount("t", N "/d", "tmpfs", 0, "size=16m");
    remount(M, MS_NOEXEC | MS_NODEV | MS_RDONLY);
    CHILD(
        res("unshare", newuser());
        int nd = open("/tmp", O_PATH);
        res("tmpfs", mount("t", "/tmp", "tmpfs", 0, NULL));
        mkdir("/tmp/x", 0755);
        fchdir(nd);
        res("bind", mount("ml", "/tmp/x", NULL, MS_BIND | MS_REC, NULL));
        res("bind: drop all", remount("/tmp/x", 0));
        res("bind: drop noexec", remount("/tmp/x", MS_NODEV | MS_RDONLY));
        res("bind: drop nodev", remount("/tmp/x", MS_NOEXEC | MS_RDONLY));
        res("bind: drop ro", remount("/tmp/x", MS_NODEV | MS_NOEXEC));
        res("bind: noatime", remount("/tmp/x", MS_NODEV | MS_NOEXEC | MS_RDONLY | MS_NOATIME));
        res("bind: keep", remount("/tmp/x", MS_NODEV | MS_NOEXEC | MS_RDONLY | MS_NOSUID));
        res("bind: then drop nosuid", remount("/tmp/x", MS_NODEV | MS_NOEXEC | MS_RDONLY));
        run("bind", AT_FDCWD, "/tmp/x/prog", 0);
        int t = syscall(SYS_open_tree, AT_FDCWD, "/tmp/x", OPEN_TREE_CLONE);
        res("open_tree", t);
        res("open_tree: drop noexec", setattr(t, "", 0, MOUNT_ATTR_NOEXEC));
        res("open_tree: drop ro", setattr(t, "", 0, MOUNT_ATTR_RDONLY));
        res("open_tree: atime", setattr(t, "", MOUNT_ATTR_NOATIME, MOUNT_ATTR__ATIME));
        res("open_tree: add nosuid", setattr(t, "", MOUNT_ATTR_NOSUID, 0));
        struct mount_attr a = {.attr_clr = MOUNT_ATTR_NOEXEC};
        res("open_tree_attr", syscall(467, AT_FDCWD, "/tmp/x", OPEN_TREE_CLONE, &a, sizeof a));
        mkdir("/tmp/y", 0755);
        res("move_mount", syscall(SYS_move_mount, t, "", AT_FDCWD, "/tmp/y", MOVE_MOUNT_F_EMPTY_PATH));
        res("moved: drop noexec", remount("/tmp/y", MS_NODEV | MS_RDONLY));
        // Not without the mounts that cover something.
        mkdir("/tmp/z", 0755);
        res("bind over locked", mount("mm", "/tmp/z", NULL, MS_BIND, NULL));
        res("bind covered", mount("mm/d", "/tmp/z", NULL, MS_BIND, NULL));
        res("open_tree over locked", syscall(SYS_open_tree, AT_FDCWD, "mm", OPEN_TREE_CLONE));
        res("recursive bind", mount("mm", "/tmp/z", NULL, MS_BIND | MS_REC, NULL));
        res("recursive open_tree", syscall(SYS_open_tree, AT_FDCWD, "mm", OPEN_TREE_CLONE | AT_RECURSIVE));
        res("tmpfs of its own", remount("/tmp", MS_NOEXEC));
        res("tmpfs of its own back", remount("/tmp", 0));
        // A second namespace of the same user keeps the locks.
        res("unshare again", unshare(CLONE_NEWNS));
        res("again: drop noexec", remount("/tmp/x", MS_NODEV | MS_RDONLY));
        res("again: own", remount("/tmp", MS_NODEV));
        // One of a further user locks what this one added.
        res("unshare user", newuser());
        res("further: drop noexec", remount("/tmp/x", MS_NODEV | MS_RDONLY));
        res("further: drop nodev", remount("/tmp", 0)));

    // The old root keeps its flags across pivot_root.
    CHILD(
        mkdir(N "/old", 0755);
        chdir(N);
        remount(N, MS_NODEV);
        res("unshare for pivot", newuser());
        res("pivot locked", syscall(SYS_pivot_root, ".", "old"));
        mkdir("/tmp/mm/r", 0755);
        res("bind new root", mount(N, N "/r", NULL, MS_BIND | MS_REC, NULL));
        chdir(N "/r");
        res("pivot", syscall(SYS_pivot_root, ".", "old"));
        chdir("/");
        res("old mounts: drop noexec", remount("/old/tmp/ml", MS_NODEV | MS_RDONLY)));
    // A working directory, root or descriptor from before the namespace.
    remount(M, MS_NOEXEC | MS_NODEV);
    CHILD(
        chdir(M);
        int d = open(M, O_RDONLY | O_DIRECTORY);
        char self[40];
        snprintf(self, sizeof self, "/proc/self/fd/%d", d);
        newuser();
        mount("t", "/tmp", "tmpfs", 0, NULL);
        mkdir("/tmp/x", 0755);
        res("old cwd: bind", mount(".", "/tmp/x", NULL, MS_BIND, NULL));
        res("old cwd: drop all", remount("/tmp/x", 0));
        res("old fd: bind", mount(self, "/tmp/x", NULL, MS_BIND, NULL));
        res("old fd: open_tree", syscall(SYS_open_tree, d, "", OPEN_TREE_CLONE | AT_EMPTY_PATH));
        res("old fd: setattr", setattr(d, "", MOUNT_ATTR_NOSUID, 0));
        res("old fd: remount", remount(self, 0)));
    CHILD(
        chdir(N);
        int d = open(N, O_RDONLY | O_DIRECTORY);
        unshare(CLONE_NEWNS);
        res("copy: noexec", remount(N, MS_NOEXEC));
        run("copy: cwd", AT_FDCWD, "prog", 0);
        run("copy: old fd", d, "prog", 0));
    run("copy: outside", AT_FDCWD, N "/prog", 0);
    // Mounts over the root don't change what is under them.
    CHILD(
        unshare(CLONE_NEWNS);
        chroot(M);
        chdir("/");
        res("over root", mount("t", "/", "tmpfs", 0, NULL));
        run("over root", AT_FDCWD, "/prog", 0);
        int f = open("/null", O_RDONLY);
        res("over root device", f));
    CHILD(
        unshare(CLONE_NEWNS);
        chroot(M);
        chdir("/");
        res("root unmounted", umount2("/", MNT_DETACH));
        run("root unmounted", AT_FDCWD, "/prog", 0);
        run("root unmounted, cwd", AT_FDCWD, "prog", 0));
    // Other mounts moving.
    CHILD(
        unshare(CLONE_NEWNS);
        mkdir("/tmp/p", 0755);
        mkdir("/tmp/q", 0755);
        mount("t", "/tmp/p", "tmpfs", 0, NULL);
        chdir(M);
        umount2(M, MNT_DETACH);
        res("move another", mount("/tmp/p", "/tmp/q", NULL, 8192, NULL));
        run("after a move", AT_FDCWD, "prog", 0);
        res("after a move device", open("null", O_RDONLY)));
    // ".." leads to the parent mount, whatever covers it.
    mkdir(M "/a", 0755);
    mkdir(M "/a/b", 0755);
    fill(M "/a");
    CHILD(
        unshare(CLONE_NEWNS);
        mount("t", M "/a/b", "tmpfs", 0, NULL);
        chdir(M "/a/b");
        mount("t", M, "tmpfs", 0, NULL);
        run("dotdot below", AT_FDCWD, "../prog", 0);
        res("dotdot below device", open("../null", O_RDONLY));
        run("dotdot", AT_FDCWD, "../../prog", 0);
        res("dotdot device", open("../../null", O_RDONLY));
        unshare(CLONE_NEWNS);
        run("dotdot below in a copy", AT_FDCWD, "../prog", 0);
        run("dotdot in a copy", AT_FDCWD, "../../prog", 0));
    // ".." never leaves the root, though a mount covers it.
    mkdir(N "/jail", 0755);
    mkdir(N "/jail/d", 0755);
    mkdir(N "/jail/old", 0755);
    close(open(N "/marker", O_CREAT | O_WRONLY, 0644));
    CHILD(
        unshare(CLONE_NEWNS);
        int d = open(N "/jail", O_PATH);
        chroot(N "/jail");
        mount("t", "/", "tmpfs", 0, NULL);
        res("jail", open("/d/../../marker", O_RDONLY));
        res("jail, more", open("/d/../../../../marker", O_RDONLY));
        chdir("/d");
        res("jail, cwd", open("../../marker", O_RDONLY));
        for (int i = 0; i < 2; i++) {
            struct open_how h = {.resolve = i ? RESOLVE_IN_ROOT : RESOLVE_BENEATH};
            res("openat2 below", syscall(SYS_openat2, d, "d/../../marker", &h, sizeof h));
            res("openat2 up", syscall(SYS_openat2, d, "../marker", &h, sizeof h));
        });
    CHILD(
        unshare(CLONE_NEWNS);
        chroot(M);
        mount("t", "/", "tmpfs", 0, NULL);
        res("jail on a mount", open("/a/../../mm/marker", O_RDONLY));
        res("its own root", open("/a/../null", O_RDONLY)));
    CHILD(
        unshare(CLONE_NEWNS);
        mount(N "/jail", N "/jail", NULL, MS_BIND, NULL);
        chdir(N "/jail");
        res("jail pivot", syscall(SYS_pivot_root, ".", "old"));
        chdir("/");
        umount2("/old", MNT_DETACH);
        newuser();
        mount("t", "/", "tmpfs", 0, NULL);
        res("pivoted jail", open("/d/../../marker", O_RDONLY));
        res("pivoted jail d", open("/d/..", O_RDONLY)));
    // Nor through a stack of mounts, whatever its height.
    mkdir(N "/src", 0755);
    mkdir(N "/src/data", 0755);
    close(open(N "/src/secret", O_CREAT | O_WRONLY, 0644));
    CHILD(
        unshare(CLONE_NEWNS);
        mount(N "/src/data", N "/jail/d", NULL, MS_BIND, NULL);
        chroot(N "/jail");
        chdir("/");
        for (int i = 1; i <= 130; i++) {
            if (mount("t", "/d", "tmpfs", 0, NULL) < 0)
                res("stack", -1);
            int k = open("/d/../secret", O_RDONLY);
            if (k >= 0 || errno != ENOENT)
                printf("stack of %d: %s\n", i, k >= 0 ? "ok" : strerrorname_np(errno));
            if (i % 32 == 0)
                res("stack, up", open("/d/../old", O_RDONLY));
        });
    // A bind's root goes up to the bind's own parent.
    CHILD(
        unshare(CLONE_NEWNS);
        mkdir(N "/c", 0755);
        mount(M, N "/c", NULL, MS_BIND, NULL);
        chdir(N "/c");
        mount(M, "/tmp/p", NULL, MS_BIND, NULL);
        run("up from a bind", AT_FDCWD, "../prog", 0));
    puts("TEST PASS mntlocks");
    return 0;
}
