// A filesystem remounted read-only leaves the others alone.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static const char *const at[] = {"/", "/t/proc", "/t/proc2", "/t/sys", "/t/sys2", "/t/cg", "/t/cg2", "/t/mq", "/t/mq2", "/t/bind"};
#define N (sizeof at / sizeof *at)

// Which are read-only: the filesystem, and by trying (root, mq).
static void show(const char *what) {
    printf("%s:", what);
    for (unsigned i = 0; i < N; i++) {
        struct statvfs v;
        statvfs(at[i], &v);
        printf(" %d", !!(v.f_flag & ST_RDONLY));
    }
    int a = open("/probe", O_CREAT | O_RDWR, 0600);
    printf(" / %s", err(a));
    int b = open("/t/mq/probe", O_CREAT | O_RDWR, 0600);
    printf(" mq %s", err(b));
    int c = open("/t/proc/sys/kernel/hostname", O_WRONLY);
    printf(" proc %s", err(c));
    int d = open("/t/cg/cgroup.procs", O_WRONLY);
    printf(" cg %s\n", err(d));
    close(a), close(b), close(c), close(d);
    unlink("/probe"), unlink("/t/mq/probe");
    fflush(stdout);
}

static void remount(const char *p) {
    char w[64];
    long r = mount("none", p, "none", MS_REMOUNT | MS_RDONLY, NULL);
    snprintf(w, sizeof w, "ro %s %s", p, err(r));
    show(w);
    mount("none", p, "none", MS_REMOUNT, NULL);
    int fd = syscall(SYS_fspick, AT_FDCWD, p, 0);
    r = syscall(SYS_fsconfig, fd, 0, "ro", NULL, 0);
    if (!r)
        r = syscall(SYS_fsconfig, fd, 7, NULL, NULL, 0);
    snprintf(w, sizeof w, "fsconfig ro %s %s", p, err(r));
    show(w);
    r = syscall(SYS_fsconfig, fd, 0, "rw", NULL, 0);
    close(fd);
    fd = syscall(SYS_fspick, AT_FDCWD, p, 0);
    r = syscall(SYS_fsconfig, fd, 0, "rw", NULL, 0);
    if (!r)
        r = syscall(SYS_fsconfig, fd, 7, NULL, NULL, 0);
    snprintf(w, sizeof w, "fsconfig rw %s %s", p, err(r));
    show(w);
    close(fd);
    mount("none", p, "none", MS_REMOUNT, NULL);
}

int main(void) {
    mkdir("/t", 0755);
    static const char *const ty[] = {"proc", "proc", "sysfs", "sysfs", "cgroup2", "cgroup2", "mqueue", "mqueue"};
    for (unsigned i = 0; i < 8; i++) {
        mkdir(at[i + 1], 0755);
        printf("mount %s: %s\n", at[i + 1], err(mount(ty[i], at[i + 1], ty[i], 0, NULL)));
    }
    mkdir("/t/bind", 0755);
    printf("bind: %s\n", err(mount("/t/proc/sys", "/t/bind", NULL, MS_BIND, NULL)));
    // Which share a filesystem, by st_dev and by mountinfo.
    unsigned long dev[N];
    for (unsigned i = 0; i < N; i++) {
        struct stat s;
        stat(at[i], &s);
        dev[i] = s.st_dev;
        unsigned k = 0;
        while (dev[k] != dev[i])
            k++;
        char b[4096], want[64];
        snprintf(want, sizeof want, " %u:%u ", major(s.st_dev), minor(s.st_dev));
        int same = 0;
        FILE *f = fopen("/t/proc/self/mountinfo", "r");
        while (fgets(b, sizeof b, f)) {
            char m[256];
            sscanf(b, "%*s %*s %*s %*s %255s", m);
            if (!strcmp(m, at[i]))
                same = strstr(b, want) != 0;
        }
        fclose(f);
        printf("%s: same as %s, major %u, mountinfo %d\n", at[i], at[k], major(s.st_dev), same);
    }
    show("at first");
    for (unsigned i = 1; i < N; i++)
        remount(at[i]);
    // Open for writing, a file keeps only its own filesystem writable.
    int w = open("/t/proc/sys/kernel/hostname", O_WRONLY);
    printf("busy: %s", err(mount("none", "/t/proc", "none", MS_REMOUNT | MS_RDONLY, NULL)));
    printf(", other %s", err(mount("none", "/t/proc2", "none", MS_REMOUNT | MS_RDONLY, NULL)));
    close(w);
    printf(", closed %s\n", err(mount("none", "/t/proc", "none", MS_REMOUNT | MS_RDONLY, NULL)));
    // Every way to ask gives the same device.
    for (unsigned i = 0; i < N; i++) {
        struct stat s, f;
        struct statx x;
        int d = open(at[i], O_PATH);
        stat(at[i], &s);
        fstat(d, &f);
        statx(d, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &x);
        fchdir(d);
        struct stat c;
        fstatat(AT_FDCWD, "", &c, AT_EMPTY_PATH);
        printf("device of %s: %d %d %d\n", at[i], f.st_dev == s.st_dev, c.st_dev == s.st_dev,
               makedev(x.stx_dev_major, x.stx_dev_minor) == s.st_dev);
        close(d);
    }
    puts("TEST PASS sbro");
    return 0;
}
