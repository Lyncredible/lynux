// pivot_root(2) and mount(MS_MOVE) in a private mount namespace: errors,
// the old root at put_old, cwd/root moved, /proc/self/mounts relative to
// the new root, lazy unmount of the old root, runc's pivot_root(".", "."),
// and moving a mount with its submounts.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); \
            fails++;                                                              \
        }                                                                         \
    } while (0)

static int pivot(const char *n, const char *o) { return syscall(SYS_pivot_root, n, o); }

static char buf[4096];
static const char *slurp(const char *path) {
    buf[0] = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return "";
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    return buf;
}

static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }

// Mount points in /proc/self/mounts, sorted, space separated.
static const char *points(void) {
    static char out[1024], mps[32][256];
    char *v[32];
    int n = 0;
    out[0] = 0;
    char *s = (char *)slurp("/proc/self/mounts");
    for (char *l = strtok(s, "\n"); l && n < 32; l = strtok(0, "\n")) {
        char dev[256];
        if (sscanf(l, "%255s %255s", dev, mps[n]) == 2) {
            v[n] = mps[n];
            n++;
        }
    }
    qsort(v, n, sizeof v[0], cmp);
    for (int i = 0; i < n; i++) {
        strcat(out, v[i]);
        strcat(out, " ");
    }
    return out;
}

static void touch(const char *p) { close(open(p, O_CREAT | O_WRONLY, 0644)); }

static int run(void (*f)(void)) {
    pid_t p = fork();
    if (p == 0) {
        alarm(20);
        if (unshare(CLONE_NEWNS)) _exit(90);
        mount(0, "/", 0, MS_REC | MS_PRIVATE, 0);
        f();
        _exit(fails ? 1 : 0);
    }
    int ws;
    waitpid(p, &ws, 0);
    return WIFEXITED(ws) ? WEXITSTATUS(ws) : 100 + WTERMSIG(ws);
}

static void pivot_test(void) {
    // A tmpfs root chrooted into, holding the new root (another tmpfs).
    mkdir("/a", 0755);
    CHECK(mount("tmpfs", "/a", "tmpfs", 0, 0) == 0);
    mkdir("/a/b", 0755);
    mkdir("/a/x", 0755);
    CHECK(mount("tmpfs", "/a/b", "tmpfs", 0, 0) == 0);
    mkdir("/a/b/old", 0755);
    mkdir("/a/b/proc", 0755);
    touch("/a/b/hello");
    CHECK(mount("proc", "/a/b/proc", "proc", 0, 0) == 0);
    CHECK(chroot("/a") == 0 && chdir("/") == 0);
    // On the current root's mount; put_old not under the new root.
    CHECK(pivot("/x", "/x") == -1 && errno == EBUSY);
    CHECK(pivot("/b", "/x") == -1 && errno == EBUSY);
    mkdir("/b/old/in", 0755);
    CHECK(pivot("/b/old", "/b/old/in") == -1 && errno == EINVAL); // not a mount
    CHECK(mount("tmpfs", "/x", "tmpfs", 0, 0) == 0);
    CHECK(pivot("/b", "/x") == -1 && errno == EINVAL); // put_old outside
    CHECK(umount("/x") == 0);
    CHECK(pivot("/b", "/b/nosuch") == -1 && errno == ENOENT);
    CHECK(pivot("/b/hello", "/b/old") == -1 && errno == ENOTDIR);
    CHECK(chdir("/b") == 0);
    CHECK(pivot(".", "old") == 0);
    char cwd[256];
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0);
    CHECK(access("/hello", F_OK) == 0 && access("/old/x", F_OK) == 0 && access("/old/b", F_OK) == 0);
    CHECK(access("/old/b/hello", F_OK) == -1); // the new root left its old place
    CHECK(strcmp(points(), "/ /old /proc ") == 0);
    printf("mounts: %s\n", points());
    // The old root goes away lazily.
    CHECK(umount2("/old", 0) == 0 || errno == EBUSY);
    CHECK(access("/old/x", F_OK) == -1 || umount2("/old", MNT_DETACH) == 0);
    CHECK(access("/old/x", F_OK) == -1);
    CHECK(strcmp(points(), "/ /proc ") == 0);
    puts("pivot ok");

    // runc: pivot_root(".", ".") stacks the old root on the new one;
    // unmounting "." reveals the new root.
    mkdir("/n", 0755);
    CHECK(mount("tmpfs", "/n", "tmpfs", 0, 0) == 0);
    touch("/n/marker");
    CHECK(chdir("/n") == 0);
    CHECK(pivot(".", ".") == 0);
    CHECK(umount2(".", MNT_DETACH) == 0);
    CHECK(chdir("/") == 0);
    CHECK(access("/marker", F_OK) == 0 && access("/hello", F_OK) == -1);
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/") == 0);
    puts("dotdot ok");
}

static void move_test(void) {
    mkdir("/m1", 0755);
    mkdir("/m2", 0755);
    CHECK(mount("tmpfs", "/m1", "tmpfs", 0, 0) == 0);
    touch("/m1/f");
    mkdir("/m1/sub", 0755);
    CHECK(mount("tmpfs", "/m1/sub", "tmpfs", 0, 0) == 0);
    touch("/m1/sub/g");
    CHECK(chdir("/m1/sub") == 0);
    CHECK(mount("/m1", "/m2", 0, MS_MOVE, 0) == 0);
    CHECK(access("/m2/f", F_OK) == 0 && access("/m2/sub/g", F_OK) == 0);
    CHECK(access("/m1/f", F_OK) == -1);
    char cwd[256];
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/m2/sub") == 0);
    const char *p = points();
    CHECK(strstr(p, " /m2 /m2/sub ") != 0 && strstr(p, "/m1") == 0);
    printf("moved: %s\n", p);
    CHECK(mount("/m2", "/m2/sub", 0, MS_MOVE, 0) == -1 && errno == ELOOP);
    CHECK(mount("/m2/f", "/m1", 0, MS_MOVE, 0) == -1 && errno == EINVAL); // not a mount
    // Unmounting a mount with submounts: EBUSY, unless detached.
    CHECK(chdir("/") == 0);
    CHECK(umount2("/m2", 0) == -1 && errno == EBUSY);
    CHECK(umount2("/m2", MNT_DETACH) == 0);
    CHECK(strstr(points(), "/m2") == 0 && access("/m2/f", F_OK) == -1);
    puts("move ok");
}

// Working directories after pivot_root: the caller's in a subdirectory of
// the new root, and two other processes in the namespace, one under the new
// root and one under the old (now at put_old).
static void cwd_test(void) {
    mkdir("/c", 0755);
    CHECK(mount("tmpfs", "/c", "tmpfs", 0, 0) == 0);
    mkdir("/c/new", 0755);
    CHECK(mount("tmpfs", "/c/new", "tmpfs", 0, 0) == 0);
    mkdir("/c/new/sub", 0755);
    mkdir("/c/new/old", 0755);
    mkdir("/c/new/proc", 0755);
    mkdir("/c/etcdir", 0755);
    CHECK(mount("proc", "/c/new/proc", "proc", 0, 0) == 0);
    CHECK(chroot("/c") == 0);
    int go[2], back[2], ready[2];
    CHECK(pipe(go) == 0 && pipe(back) == 0 && pipe(ready) == 0);
    const char *dirs[2] = {"/new/sub", "/etcdir"};
    pid_t sib[2];
    for (int i = 0; i < 2; i++) {
        sib[i] = fork();
        if (sib[i] == 0) {
            char c, w[128] = {0};
            if (chdir(dirs[i]) || write(ready[1], "r", 1) != 1 || read(go[0], &c, 1) != 1)
                _exit(1);
            if (!getcwd(w, sizeof w)) strcpy(w, "?");
            write(back[1], w, sizeof w);
            _exit(0);
        }
    }
    char r2[2];
    CHECK(read(ready[0], r2, 1) == 1 && read(ready[0], r2, 1) == 1);
    CHECK(chdir("/new/sub") == 0);
    CHECK(pivot("/new", "/new/old") == 0);
    char cwd[256];
    CHECK(getcwd(cwd, sizeof cwd) && strcmp(cwd, "/sub") == 0);
    printf("cwd: %s\n", cwd);
    // A mount relative to the cwd lands there.
    mkdir("here", 0755);
    CHECK(mount("tmpfs", "here", "tmpfs", 0, 0) == 0);
    CHECK(strstr(points(), " /sub/here ") != 0);
    CHECK(write(go[1], "gg", 2) == 2);
    int sub = 0, old = 0;
    for (int i = 0; i < 2; i++) {
        char w[128] = {0};
        CHECK(read(back[0], w, sizeof w) == sizeof w);
        printf("sibling cwd: %s\n", w);
        sub += strcmp(w, "/sub") == 0;
        old += strcmp(w, "/old/etcdir") == 0;
    }
    CHECK(sub == 1 && old == 1);
    for (int i = 0; i < 2; i++) waitpid(sib[i], 0, 0);
    puts("cwd ok");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    CHECK(run(pivot_test) == 0);
    CHECK(run(move_test) == 0);
    CHECK(run(cwd_test) == 0);
    // The parent's namespace is untouched.
    CHECK(access("/a/b", F_OK) == -1 || strstr(points(), "/a") == 0);
    if (!fails) puts("TEST PASS pivot");
    return fails != 0;
}
