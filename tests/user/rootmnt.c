// The root mount is remounted and changed like any other.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static void show(const char *what) {
    char l[512], o[100], ty[100], so[200];
    FILE *f = fopen("/proc/self/mountinfo", "r");
    struct statvfs v;
    while (fgets(l, sizeof l, f)) {
        char target[100];
        if (sscanf(l, "%*d %*d %*s %*s %99s %99s", target, o) == 2 && !strcmp(target, "/") &&
            sscanf(strstr(l, " - "), " - %99s %*s %199s", ty, so) == 2) {
            so[2] = 0;
            printf("%s: %s, %s", what, o, so);
        }
    }
    fclose(f);
    statvfs("/", &v);
    int fd = open("/made", O_CREAT | O_WRONLY, 0755);
    printf(", statvfs %lx, create %s", v.f_flag & 0xf, err(fd));
    if (fd >= 0)
        close(fd);
    printf(", chmod %s\n", err(chmod("/made", 0700)));
}

static int attr(unsigned long set, unsigned long clr) {
    unsigned long a[4] = {set, clr, 0, 0};
    return syscall(SYS_mount_setattr, AT_FDCWD, "/", 0, a, sizeof a);
}

static int pick(const char *flag) {
    int p = syscall(SYS_fspick, AT_FDCWD, "/", 0);
    syscall(SYS_fsconfig, p, 0, flag, 0, 0);
    int r = syscall(SYS_fsconfig, p, 7, 0, 0, 0), e = errno;
    close(p);
    errno = e;
    return r;
}

int main(void) {
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    mkdir("/t", 0755);
    show("at first");
    printf("remount ro %s\n", err(mount("none", "/", 0, MS_REMOUNT | MS_RDONLY, 0)));
    show("ro");
    printf("remount rw %s\n", err(mount("none", "/", 0, MS_REMOUNT, 0)));
    show("rw");
    int w = open("/made", O_WRONLY);
    printf("busy ro %s", err(mount("none", "/", 0, MS_REMOUNT | MS_RDONLY, 0)));
    printf(", bind %s\n", err(mount("none", "/", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0)));
    close(w);
    printf("bind ro,nosuid %s\n", err(mount("none", "/", 0, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID, 0)));
    show("bind ro");
    printf("remount noatime,nodev %s\n", err(mount("none", "/", 0, MS_REMOUNT | MS_NOATIME | MS_NODEV, 0)));
    show("flags");
    printf("remount plain %s\n", err(mount("none", "/", 0, MS_REMOUNT, 0)));
    show("plain");
    printf("setattr %s\n", err(attr(1 | 8, 0)));
    show("attr ro,noexec");
    printf("setattr %s\n", err(attr(0, 1 | 8)));
    show("attr cleared");
    printf("fsconfig ro %s\n", err(pick("ro")));
    show("sb ro");
    printf("fsconfig rw %s\n", err(pick("rw")));
    show("sb rw");
    // Another namespace has its own root mount, on the same filesystem.
    if (fork() == 0) {
        printf("unshare %s\n", err(unshare(CLONE_NEWNS)));
        printf("there bind ro %s\n", err(mount("none", "/", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0)));
        show("there");
        _exit(0);
    }
    wait(0);
    show("here");
    // Seen through a bind, and from a chroot there.
    printf("bind / %s\n", err(mount("/", "/t", 0, MS_BIND, 0)));
    printf("ro there %s\n", err(mount("none", "/t", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0)));
    printf("create there %s", err(mkdir("/t/new", 0755)));
    printf(", here %s\n", err(mkdir("/new", 0755)));
    if (fork() == 0) {
        printf("chroot %s\n", err(chroot("/t")));
        chdir("/");
        printf("create %s", err(mkdir("/new2", 0755)));
        printf(", rw %s", err(mount("none", "/", 0, MS_REMOUNT | MS_BIND, 0)));
        printf(", create %s\n", err(mkdir("/new2", 0755)));
        _exit(0);
    }
    wait(0);
    printf("umount /t %s\n", err(umount2("/t", MNT_DETACH)));
    show("last");
    // By a descriptor from before a chroot into another mount.
    printf("tmpfs %s\n", err(mount("none", "/t", "tmpfs", 0, 0)));
    int top = open("/", O_PATH);
    if (fork() == 0) {
        unsigned long a[4] = {1, 0, 0, 0};
        chroot("/t");
        printf("by descriptor %s", err(syscall(SYS_mount_setattr, top, "", AT_EMPTY_PATH, a, sizeof a)));
        printf(", create in the chroot %s\n", err(mkdir("/new3", 0755)));
        _exit(0);
    }
    wait(0);
    show("after it");
    puts("TEST PASS rootmnt");
}
