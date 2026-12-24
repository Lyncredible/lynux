// Per-mount flags: nosuid, nodev, noexec, the atime ones, nosymfollow, set
// by mount(2), remount, bind, fsmount and mount_setattr; how they show and
// what they stop. Expected output recorded on Linux 7.0.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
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
#ifndef MS_RDONLY
#define MS_RDONLY 1
#define MS_NOSUID 2
#define MS_NODEV 4
#define MS_NOEXEC 8
#define MS_REMOUNT 32
#define MS_NOSYMFOLLOW 256
#define MS_NOATIME 1024
#define MS_NODIRATIME 2048
#define MS_BIND 4096
#define MS_REC 16384
#define MS_RELATIME (1 << 21)
#define MS_STRICTATIME (1 << 24)
#endif

#define M "/tmp/mf"
#define N "/tmp/mg"

static void res(const char *what, long r) {
    if (r < 0)
        printf("%s: %s\n", what, strerrorname_np(errno));
    else
        printf("%s: ok\n", what);
}
static void opts(const char *what, const char *at) {
    char line[1024], dev[128], dir[128], ty[64], o[256], *last = NULL;
    FILE *f = fopen("/proc/self/mounts", "r");
    static char keep[256];
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%127s %127s %63s %255s", dev, dir, ty, o) == 4 && !strcmp(dir, at))
            last = strcpy(keep, o);
    fclose(f);
    // Only the options of the mount, not the filesystem's.
    if (last) {
        char *c = strstr(last, ",size=");
        if (c) *c = 0;
        c = strstr(last, ",inode64");
        if (c) *c = 0;
    }
    struct statfs s;
    statfs(at, &s);
    char info[256] = "";
    f = fopen("/proc/self/mountinfo", "r");
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%*s %*s %*s %*s %127s %255s", dir, o) == 2 && !strcmp(dir, at))
            strcpy(info, o);
    fclose(f);
    printf("%s: %s | %s | statfs %lx\n", what, last ? last : "none", info, (long)s.f_flags);
}
static int aged(const char *p, int dir) {
    struct timespec t[2] = {{1000, 0}, {2000, 0}};
    utimensat(AT_FDCWD, p, t, 0);
    struct stat a, b;
    stat(p, &a);
    usleep(20000);
    char buf[512];
    int fd = open(p, O_RDONLY);
    if (dir)
        getdents64(fd, buf, sizeof buf);
    else
        read(fd, buf, 1);
    close(fd);
    stat(p, &b);
    int r = a.st_atim.tv_sec != b.st_atim.tv_sec;
    // Once more: only strictatime records it.
    usleep(20000);
    fd = open(p, O_RDONLY);
    if (dir)
        getdents64(fd, buf, sizeof buf);
    else
        read(fd, buf, 1);
    close(fd);
    stat(p, &a);
    return r + 2 * (a.st_atim.tv_nsec != b.st_atim.tv_nsec);
}
static void run(const char *what, const char *p) {
    pid_t c = fork();
    if (c == 0) {
        execl(p, p, "x", NULL);
        _exit(errno);
    }
    int st;
    waitpid(c, &st, 0);
    errno = WEXITSTATUS(st);
    res(what, errno ? -1 : 0);
}
// What the flags stop.
static void effect(const char *what) {
    char b[80];
#define W(s) (snprintf(b, sizeof b, "%s %s", what, s), b)
    int fd = open(M "/null", O_RDWR);
    res(W("open device"), fd);
    close(fd);
    res(W("O_PATH device"), fd = open(M "/null", O_PATH));
    close(fd);
    run(W("exec"), M "/prog");
    run(W("script"), M "/script");
    res(W("access X"), access(M "/prog", X_OK));
    res(W("access X dir"), access(M "/d", X_OK));
    fd = open(M "/prog", O_RDONLY);
    void *p = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    res(W("mmap exec"), p == MAP_FAILED ? -1 : 0);
    p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    res(W("mprotect exec"), mprotect(p, 4096, PROT_READ | PROT_EXEC));
    close(fd);
    struct stat st;
    res(W("follow link"), stat(M "/link", &st));
    res(W("follow link inside"), stat(M "/dlink/x", &st));
    res(W("lstat link"), lstat(M "/link", &st));
    char l[64];
    res(W("readlink"), readlink(M "/link", l, sizeof l));
    int a = aged(M "/f", 0), d = aged(M "/d", 1);
    printf("%s atime: file %d dir %d\n", what, a, d);
}
static void fill(void) {
    mknod(M "/null", S_IFCHR | 0666, makedev(1, 3));
    char buf[4096];
    int s = open("/proc/self/exe", O_RDONLY), d = open(M "/prog", O_CREAT | O_WRONLY, 0755), n;
    while ((n = read(s, buf, sizeof buf)) > 0)
        write(d, buf, n);
    close(s);
    close(d);
    d = open(M "/script", O_CREAT | O_WRONLY, 0755);
    write(d, "#!/proc/self/exe x\n", 19);
    close(d);
    d = open(M "/f", O_CREAT | O_WRONLY, 0644);
    write(d, "x", 1);
    close(d);
    mkdir(M "/d", 0755);
    close(open(M "/d/x", O_CREAT | O_WRONLY, 0644));
    symlink("f", M "/link");
    symlink("d", M "/dlink");
}
static int setattr(const char *p, unsigned long set, unsigned long clr) {
    struct mount_attr a = {.attr_set = set, .attr_clr = clr};
    return syscall(SYS_mount_setattr, AT_FDCWD, p, 0, &a, sizeof a);
}

int main(int argc, char **argv) {
    if (argc > 1)
        return 0;
    setvbuf(stdout, NULL, _IOLBF, 0);
    mkdir(M, 0755);
    mkdir(N, 0755);
    struct { const char *n; unsigned long f; } k[] = {
        {"plain", 0}, {"nosuid", MS_NOSUID}, {"nodev", MS_NODEV}, {"noexec", MS_NOEXEC},
        {"noatime", MS_NOATIME}, {"nodiratime", MS_NODIRATIME}, {"relatime", MS_RELATIME},
        {"strictatime", MS_STRICTATIME}, {"nosymfollow", MS_NOSYMFOLLOW},
        {"noatime+relatime", MS_NOATIME | MS_RELATIME},
        {"noatime+strictatime", MS_NOATIME | MS_STRICTATIME},
        {"all", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOATIME | MS_NODIRATIME | MS_NOSYMFOLLOW},
    };
    for (unsigned i = 0; i < sizeof k / sizeof *k; i++) {
        res(k[i].n, mount("t", M, "tmpfs", k[i].f, "size=16m"));
        opts(k[i].n, M);
        if (!(k[i].f & MS_RDONLY)) {
            fill();
            effect(k[i].n);
        }
        umount2(M, 0);
    }

    // Remount: other flags are replaced, atime ones kept unless one is given.
    mount("t", M, "tmpfs", MS_NOSUID | MS_NOATIME | MS_NODEV, "size=16m");
    res("remount noexec", mount(NULL, M, NULL, MS_REMOUNT | MS_NOEXEC, NULL));
    opts("remount noexec", M);
    res("remount nodiratime", mount(NULL, M, NULL, MS_REMOUNT | MS_NODIRATIME, NULL));
    opts("remount nodiratime", M);
    res("remount strictatime", mount(NULL, M, NULL, MS_REMOUNT | MS_STRICTATIME, NULL));
    opts("remount strictatime", M);
    res("remount bare", mount(NULL, M, NULL, MS_REMOUNT, NULL));
    opts("remount bare", M);
    res("remount bind", mount(NULL, M, NULL, MS_REMOUNT | MS_BIND | MS_NODEV | MS_RDONLY, NULL));
    opts("remount bind", M);

    // A bind copies the source's flags and ignores those given.
    res("bind", mount(M, N, NULL, MS_BIND | MS_NOEXEC, NULL));
    opts("bind", N);
    res("remount the bind", mount(NULL, N, NULL, MS_REMOUNT | MS_BIND | MS_NOSUID, NULL));
    opts("remount the bind", N);
    opts("its source", M);
    umount2(N, 0);
    umount2(M, 0);
    mount("t", M, "tmpfs", 0, "size=16m");
    res("bind ro", mount(M, N, NULL, MS_BIND | MS_RDONLY, NULL));
    opts("bind ro", N);
    umount2(N, 0);

    // mount_setattr.
    res("setattr noexec", setattr(M, MOUNT_ATTR_NOEXEC | MOUNT_ATTR_NODEV, 0));
    opts("setattr noexec", M);
    res("setattr noatime without clearing", setattr(M, MOUNT_ATTR_NOATIME, 0));
    res("setattr noatime", setattr(M, MOUNT_ATTR_NOATIME, MOUNT_ATTR__ATIME));
    opts("setattr noatime", M);
    res("setattr part of atime", setattr(M, 0, MOUNT_ATTR_NOATIME));
    res("setattr both", setattr(M, MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME, MOUNT_ATTR__ATIME));
    res("setattr strictatime", setattr(M, MOUNT_ATTR_STRICTATIME, MOUNT_ATTR__ATIME));
    opts("setattr strictatime", M);
    res("setattr relatime", setattr(M, 0, MOUNT_ATTR__ATIME));
    opts("setattr relatime", M);
    res("setattr nodiratime", setattr(M, MOUNT_ATTR_NODIRATIME | MOUNT_ATTR_NOSYMFOLLOW, MOUNT_ATTR_NOEXEC));
    opts("setattr nodiratime", M);
    res("setattr set and clear", setattr(M, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NOSUID));
    opts("setattr set and clear", M);
    umount2(M, 0);

    // fsmount and open_tree.
    int fs = syscall(SYS_fsopen, "tmpfs", 0);
    syscall(SYS_fsconfig, fs, FSCONFIG_CMD_CREATE, 0, 0, 0);
    res("fsmount both atimes", syscall(SYS_fsmount, fs, 0, MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME));
    int m = syscall(SYS_fsmount, fs, 0, MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC | MOUNT_ATTR_NOATIME);
    res("fsmount", m);
    struct statfs s;
    fstatfs(m, &s);
    printf("fsmount fd: statfs %lx\n", (long)s.f_flags);
    res("move_mount", syscall(SYS_move_mount, m, "", AT_FDCWD, M, MOVE_MOUNT_F_EMPTY_PATH));
    opts("fsmount", M);
    close(m);
    int t = syscall(SYS_open_tree, AT_FDCWD, M, OPEN_TREE_CLONE);
    res("open_tree", t);
    struct mount_attr a = {.attr_set = MOUNT_ATTR_NOSUID, .attr_clr = MOUNT_ATTR_NODEV};
    res("setattr detached", syscall(SYS_mount_setattr, t, "", AT_EMPTY_PATH, &a, sizeof a));
    res("move_mount tree", syscall(SYS_move_mount, t, "", AT_FDCWD, N, MOVE_MOUNT_F_EMPTY_PATH));
    opts("tree", N);

    // In a user namespace the flags of inherited mounts are locked.
    pid_t c = fork();
    if (c == 0) {
        res("unshare", unshare(CLONE_NEWUSER | CLONE_NEWNS));
        res("locked: drop noexec", mount(NULL, M, NULL, MS_REMOUNT | MS_BIND | MS_NODEV | MS_NOATIME, NULL));
        res("locked: drop nodev", mount(NULL, M, NULL, MS_REMOUNT | MS_BIND | MS_NOEXEC | MS_NOATIME, NULL));
        res("locked: change atime", mount(NULL, M, NULL, MS_REMOUNT | MS_BIND | MS_NODEV | MS_NOEXEC | MS_RELATIME, NULL));
        res("locked: keep atime", mount(NULL, M, NULL, MS_REMOUNT | MS_BIND | MS_NODEV | MS_NOEXEC, NULL));
        res("locked: add nosuid", mount(NULL, M, NULL, MS_REMOUNT | MS_BIND | MS_NODEV | MS_NOEXEC | MS_NOSUID, NULL));
        opts("locked", M);
        res("locked: setattr noexec", setattr(M, 0, MOUNT_ATTR_NOEXEC));
        res("locked: setattr atime", setattr(M, 0, MOUNT_ATTR__ATIME));
        _exit(0);
    }
    waitpid(c, NULL, 0);
    puts("TEST PASS mntflags");
    return 0;
}
