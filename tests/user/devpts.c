// devpts instances: every mount is a new instance with its own slave
// numbering and its uid=/gid=/mode=/ptmxmode=/max= options (shown in
// /proc/mounts and mountinfo, applied to new slaves and the ptmx node);
// a ptmx device node opens the instance mounted at "pts" beside it
// (ENOENT/ENODEV without one); a slave's number made with mknod outside
// devpts opens nothing (EIO); remount and fspick reconfigure replace the
// options. Compared against Linux (tools/linux-ref.sh).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                         \
    do {                                                                                 \
        if (!(c)) {                                                                      \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);        \
            fails++;                                                                     \
        }                                                                                \
    } while (0)

#define fsconfig(fd, c, k, v, a) syscall(431, fd, c, k, v, a)
#define fspick(d, p, f) syscall(433, d, p, f)

static char buf[16384];

static int has(const char *file, const char *needle) {
    int fd = open(file, O_RDONLY);
    int n = 0, r;
    while ((r = read(fd, buf + n, sizeof buf - 1 - n)) > 0) n += r;
    close(fd);
    buf[n] = 0;
    if (!strstr(buf, needle)) {
        printf("missing in %s: %s\n", file, needle);
        return 0;
    }
    return 1;
}

static int ptn(int fd) {
    unsigned n = ~0u;
    return ioctl(fd, TIOCGPTN, &n) == 0 ? (int)n : -1;
}

// A new master in `dir`'s instance, unlocked: its index.
static int newpty(const char *ptmx, int *fd) {
    int z = 0;
    *fd = open(ptmx, O_RDWR | O_NOCTTY);
    if (*fd < 0) return -1;
    ioctl(*fd, TIOCSPTLCK, &z);
    return ptn(*fd);
}

static int node(const char *p, mode_t mode, uid_t uid, gid_t gid) {
    struct stat s;
    if (stat(p, &s) != 0) return 0;
    if (s.st_mode == mode && s.st_uid == uid && s.st_gid == gid) return 1;
    printf("%s: mode %o uid %d gid %d\n", p, s.st_mode, s.st_uid, s.st_gid);
    return 0;
}

static int open_err(const char *p) {
    int fd = open(p, O_RDWR | O_NOCTTY);
    if (fd >= 0) {
        close(fd);
        return 0;
    }
    return errno;
}

int main(void) {
    struct stat a, b;
    struct statfs sf;
    int m[8];

    // Independent instances and their options.
    mkdir("/t1", 0755);
    mkdir("/t2", 0755);
    mkdir("/t3", 0755);
    CHECK(mount("devpts", "/t1", "devpts", 0, NULL) == 0);
    CHECK(has("/proc/mounts", "devpts /t1 devpts rw,relatime,mode=600,ptmxmode=000 0 0\n"));
    CHECK(node("/t1/ptmx", S_IFCHR, 0, 0));
    CHECK(newpty("/t1/ptmx", &m[0]) == 0);
    CHECK(node("/t1/0", S_IFCHR | 0600, 0, 0));
    CHECK(newpty("/t1/ptmx", &m[1]) == 1);
    CHECK(mount("devpts", "/t2", "devpts", 0, "gid=5,mode=620,ptmxmode=666,max=2") == 0);
    CHECK(has("/proc/mounts",
              "devpts /t2 devpts rw,relatime,gid=5,mode=620,ptmxmode=666,max=2 0 0\n"));
    CHECK(has("/proc/self/mountinfo", " - devpts devpts rw,gid=5,mode=620,ptmxmode=666,max=2\n"));
    CHECK(node("/t2/ptmx", S_IFCHR | 0666, 0, 0));
    CHECK(newpty("/t2/ptmx", &m[2]) == 0);
    CHECK(newpty("/t2/ptmx", &m[3]) == 1);
    CHECK(open("/t2/ptmx", O_RDWR | O_NOCTTY) == -1 && errno == ENOSPC);
    CHECK(node("/t2/0", S_IFCHR | 0620, 0, 5));
    CHECK(stat("/t1", &a) == 0 && stat("/t2", &b) == 0 && a.st_dev != b.st_dev);
    CHECK(stat("/dev/pts", &b) == 0 && a.st_dev != b.st_dev);
    CHECK(statfs("/t2", &sf) == 0 && sf.f_type == 0x1cd1);
    CHECK(mount("devpts", "/t3", "devpts", 0, "uid=1000,gid=100,mode=640,newinstance") == 0);
    CHECK(has("/proc/mounts",
              "devpts /t3 devpts rw,relatime,uid=1000,gid=100,mode=640,ptmxmode=000 0 0\n"));
    CHECK(newpty("/t3/ptmx", &m[4]) == 0);
    CHECK(node("/t3/0", S_IFCHR | 0640, 1000, 100));
    printf("instances ok\n");

    CHECK(mount("devpts", "/t3", "devpts", 0, "mode=99") == -1 && errno == EINVAL);
    CHECK(mount("devpts", "/t3", "devpts", 0, "bogus=1") == -1 && errno == EINVAL);
    CHECK(mount("devpts", "/t3", "devpts", 0, "max=-1") == -1 && errno == EINVAL);
    printf("options ok\n");

    // A ptmx node opens the instance at "pts" beside it.
    mkdir("/x", 0755);
    mkdir("/x/pts", 0755);
    CHECK(mknod("/x/ptmx", S_IFCHR | 0666, makedev(5, 2)) == 0);
    CHECK(open_err("/x/ptmx") == ENODEV);
    CHECK(mount("devpts", "/x/pts", "devpts", 0, "ptmxmode=666") == 0);
    CHECK(newpty("/x/ptmx", &m[5]) == 0);
    CHECK(access("/x/pts/0", F_OK) == 0 && access("/x/pts/1", F_OK) == -1);
    CHECK(access("/t1/2", F_OK) == -1);
    mkdir("/y", 0755);
    CHECK(mknod("/y/ptmx", S_IFCHR | 0666, makedev(5, 2)) == 0);
    CHECK(open_err("/y/ptmx") == ENOENT);
    mkdir("/z", 0755);
    mkdir("/z/pts", 0755);
    CHECK(mknod("/z/ptmx", S_IFCHR | 0666, makedev(5, 2)) == 0);
    CHECK(mount("tmpfs", "/z/pts", "tmpfs", 0, NULL) == 0);
    CHECK(open_err("/z/ptmx") == ENODEV);
    CHECK(mknod("/x/slave0", S_IFCHR | 0600, makedev(136, 0)) == 0);
    CHECK(open_err("/x/slave0") == EIO);
    printf("ptmx ok\n");

    // Remount and fspick reconfigure replace the options; slaves made
    // before keep their owner and mode.
    CHECK(mount("devpts", "/t2", "devpts", MS_REMOUNT, "mode=600,ptmxmode=600,max=5") == 0);
    CHECK(has("/proc/mounts", "devpts /t2 devpts rw,relatime,mode=600,ptmxmode=600,max=5 0 0\n"));
    CHECK(node("/t2/ptmx", S_IFCHR | 0600, 0, 0));
    CHECK(newpty("/t2/ptmx", &m[6]) == 2);
    CHECK(node("/t2/2", S_IFCHR | 0600, 0, 0));
    CHECK(node("/t2/0", S_IFCHR | 0620, 0, 5));
    int pk = fspick(AT_FDCWD, "/t3", 0);
    CHECK(pk >= 0);
    CHECK(fsconfig(pk, 1, "mode", "620", 0) == 0);
    CHECK(fsconfig(pk, 1, "mode", "zz", 0) == -1 && errno == EINVAL);
    CHECK(fsconfig(pk, 7, 0, 0, 0) == 0);
    close(pk);
    CHECK(has("/proc/mounts", "devpts /t3 devpts rw,relatime,mode=620,ptmxmode=000 0 0\n"));
    printf("reconfigure ok\n");

    for (int i = 0; i < 7; i++) close(m[i]);
    if (fails) return 1;
    printf("TEST PASS devpts\n");
    return 0;
}
