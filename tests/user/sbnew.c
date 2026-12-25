// Filesystem numbers, and what outlives an unmount: ustat, f_fsid, anonymous
// devices, the read-only state, the same filesystem twice in one place.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

// The mount's and the filesystem's options at `at` (the last one there).
static void show(const char *what, const char *at) {
    char l[512], out[512] = " none\n";
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (fgets(l, sizeof l, f)) {
        char target[100], o[100], ty[100], src[100], so[100];
        if (sscanf(l, "%*d %*d %*s %*s %99s %99s", target, o) == 2 && !strcmp(target, at) &&
            sscanf(strstr(l, " - "), " - %99s %99s %99s", ty, src, so) == 3)
            snprintf(out, sizeof out, " %.2s %.2s\n", o, so);
    }
    fclose(f);
    printf("%s:%s", what, out);
}

static void numbers(const char *ty) {
    struct stat s;
    struct statfs f;
    char at[50], u[64];
    snprintf(at, sizeof at, "/t/%s", ty);
    stat(at, &s);
    statfs(at, &f);
    printf("%s: ustat %s, major %d, fsid %d\n", ty, err(syscall(SYS_ustat, s.st_dev, u)), major(s.st_dev),
           *(unsigned *)&f.f_fsid == s.st_dev);
}

static void mtu(const char *what, const char *at) {
    char p[100], b[20] = "";
    snprintf(p, sizeof p, "%s/class/net/lo/mtu", at);
    FILE *f = fopen(p, "r");
    if (f && fgets(b, sizeof b, f))
        fclose(f);
    printf("%s: mtu %s", what, b);
}

// Mounted the way mount(8) does.
static void attach(const char *ty, const char *at) {
    int f = syscall(SYS_fsopen, ty, 0);
    syscall(SYS_fsconfig, f, 6, 0, 0, 0);
    int m = syscall(SYS_fsmount, f, 0, 0);
    syscall(SYS_move_mount, m, "", AT_FDCWD, at, 4);
    close(m);
    close(f);
}

static void readonly(const char *at) {
    int t = syscall(SYS_open_tree, AT_FDCWD, at, O_CLOEXEC), p = syscall(SYS_fspick, t, "", 8);
    syscall(SYS_fsconfig, p, 0, "ro", 0, 0);
    printf("reconfigure %s\n", err(syscall(SYS_fsconfig, p, 7, 0, 0, 0)));
    close(p);
    close(t);
}

// The filesystem ends with its last user: a mount, a file or a directory.
static void users(void) {
    const char *at = "/t/cgroup2";
    attach("cgroup2", at);
    readonly(at);
    show("cgroup2 readonly", at);
    umount(at);
    attach("cgroup2", at);
    show("cgroup2 after fsmount", at);
    // Nor does having removed something there.
    mkdir("/t/cgroup2/x", 0755);
    rmdir("/t/cgroup2/x");
    readonly(at);
    umount(at);
    attach("cgroup2", at);
    show("cgroup2 after rmdir", at);
    readonly(at);
    int f = open("/t/cgroup2/cgroup.procs", O_RDONLY);
    umount2(at, MNT_DETACH);
    attach("cgroup2", at);
    show("cgroup2 after with a file open", at);
    umount(at);
    close(f);
    attach("cgroup2", at);
    show("cgroup2 after without", at);
    readonly(at);
    if (fork() == 0) {
        chdir(at);
        umount2(at, MNT_DETACH);
        _exit(0);
    }
    wait(0);
    attach("cgroup2", at);
    show("cgroup2 after a process", at);
    umount(at);
}

int main(void) {
    static const char *types[] = {"proc", "sysfs", "cgroup2", "mqueue", "tmpfs", "devpts", "ramfs"};
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    umount2("/sys", MNT_DETACH); // Lynux mounts it at boot
    mkdir("/t", 0755);
    mount("t", "/t", "tmpfs", 0, 0);
    for (int i = 0; i < 7; i++) {
        char at[50], w[60];
        const char *ty = types[i];
        snprintf(at, sizeof at, "/t/%s", ty);
        mkdir(at, 0755);
        printf("mount %s %s", ty, err(mount("none", at, ty, 0, 0)));
        printf(", again %s", err(mount("none", at, ty, 0, 0)));
        umount2(at, MNT_DETACH);
        if (!strcmp(ty, "sysfs") || !strcmp(ty, "cgroup2") || !strcmp(ty, "mqueue")) {
            // Only one was mounted.
            printf(", unmounted %s", err(umount(at)));
        } else {
            umount(at);
        }
        puts("");
        mount("none", at, ty, 0, 0);
        numbers(ty);
        // The read-only state goes with the filesystem.
        snprintf(w, sizeof w, "remount %s %s", ty, err(mount("none", at, ty, MS_REMOUNT | MS_RDONLY, 0)));
        show(w, at);
        umount(at);
        mount("none", at, ty, 0, 0);
        snprintf(w, sizeof w, "%s mounted anew", ty);
        show(w, at);
        // Another mount of it asking for read-only.
        char at2[60];
        snprintf(at2, sizeof at2, "%s2", at);
        mkdir(at2, 0755);
        snprintf(w, sizeof w, "%s second ro %s", ty, err(mount("none", at2, ty, MS_RDONLY, 0)));
        show(w, at2);
        snprintf(w, sizeof w, "%s first", ty);
        show(w, at);
        umount(at2);
        umount(at);
        // The first asking for it.
        snprintf(w, sizeof w, "%s only ro %s", ty, err(mount("none", at, ty, MS_RDONLY, 0)));
        show(w, at);
        snprintf(w, sizeof w, "%s second rw %s", ty, err(mount("none", at2, ty, 0, 0)));
        show(w, at2);
        umount(at2);
        umount(at);
    }
    users();
    // Anonymous devices have major number 0, however many there were.
    int bad = 0;
    for (int k = 0; k < 600; k++) {
        struct stat s;
        mount("none", "/t/tmpfs", "tmpfs", 0, 0);
        stat("/t/tmpfs", &s);
        bad += major(s.st_dev) != 0;
        umount("/t/tmpfs");
    }
    printf("major not 0: %d\n", bad);

    // sysfs shows an interface as it is now.
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {.ifr_name = "lo", .ifr_mtu = 1400};
    mount("none", "/t/sysfs", "sysfs", 0, 0);
    mtu("before", "/t/sysfs");
    printf("set %s\n", err(ioctl(s, SIOCSIFMTU, &r)));
    mount("none", "/t/sysfs2", "sysfs", 0, 0);
    mtu("after", "/t/sysfs");
    mtu("second", "/t/sysfs2");
    puts("TEST PASS sbnew");
}
