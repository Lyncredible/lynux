// ".." in the kernel's own filesystems, also below a bind of one of their
// directories (as container runtimes make for /proc/sys).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void res(const char *what, long r) {
    printf("%s: %s\n", what, r < 0 ? strerrorname_np(errno) : "ok");
    fflush(stdout);
}

// Whether each ".." from `path`, down from `top`, is the directory its name
// says.
static void climb(const char *top, const char *path) {
    char p[256], *e;
    snprintf(p, sizeof p, "%s", path);
    printf("%s:", path);
    if (chdir(path) < 0) {
        printf(" %s\n", strerrorname_np(errno));
        return;
    }
    while (strcmp(p, top) && (e = strrchr(p, '/')) && e != p) {
        struct stat a, b;
        *e = 0;
        if (chdir("..") < 0) {
            printf(" %s", strerrorname_np(errno));
            break;
        }
        int r = stat(".", &a) | stat(p, &b);
        printf(" %s", r ? "?" : a.st_ino == b.st_ino && a.st_dev == b.st_dev ? "ok" : "other");
    }
    printf("\n");
    fflush(stdout);
}

int main(void) {
    static const char *const d[] = {
        "/proc/sys/kernel/random", "/proc/sys/net/ipv4/conf/lo", "/proc/sys/fs/mqueue",
        "/proc/sys/vm", "/proc/self/ns", "/proc/self/fd", "/proc/self/net", "/proc/self/task",
        "/proc/tty/driver", "/proc/bus/pci", "/proc/irq/0", "/proc/fs", "/proc/driver",
        "/proc/sysvipc",
    };
    mount("p", "/proc", "proc", 0, NULL);
    mkdir("/sys", 0755);
    mount("s", "/sys", "sysfs", 0, NULL);
    unshare(CLONE_NEWNS);
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    for (unsigned i = 0; i < sizeof d / sizeof *d; i++)
        climb("/proc", d[i]);
    climb("/sys", "/sys/devices/virtual/net/lo");
    mkdir("/tmp/cg", 0755);
    res("cgroup2", mount("c", "/tmp/cg", "cgroup2", 0, NULL));
    mkdir("/tmp/cg/a", 0755);
    mkdir("/tmp/cg/a/b", 0755);
    climb("/tmp", "/tmp/cg/a/b");
    res("bind /proc/sys", mount("/proc/sys", "/proc/sys", NULL, MS_BIND, NULL));
    climb("/proc", "/proc/sys/net/ipv4/conf");
    climb("/proc", "/proc/sys/kernel/random");
    res("bind a cgroup", mount("/tmp/cg/a", "/tmp/cg/a", NULL, MS_BIND, NULL));
    climb("/tmp", "/tmp/cg/a/b");
    mkdir("/tmp/pts", 0755);
    res("devpts", mount("d", "/tmp/pts", "devpts", 0, NULL));
    climb("/tmp", "/tmp/pts");
    chdir("/tmp/pts");
    umount2("/tmp/pts", MNT_DETACH);
    res("up, unmounted", access("../ptmx", F_OK));
    chdir("/");
    umount2("/tmp/cg/a", MNT_DETACH);
    rmdir("/tmp/cg/a/b");
    rmdir("/tmp/cg/a");
    puts("TEST PASS pseudodd");
    return 0;
}
