// Inode flags on tmpfs, ext4 and memfds: FS_IOC_GETFLAGS, SETFLAGS, FSGETXATTR,
// FSSETXATTR, file_getattr and file_setattr, statx's attributes, and what
// immutable and append-only files refuse.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>
struct fattr { unsigned long long xflags; unsigned ext, next, proj, cow; };
static int line;
#define R(e) do { errno = 0; long r = (e); printf("%03d %s: %s\n", ++line, #e, r < 0 ? strerrorname_np(errno) : "ok"); } while (0)
// As chattr, passing back the extents flag: without it ext4 converts the
// file to indirect blocks.
static int setfl(int fd, unsigned f) {
    unsigned old = 0;
    ioctl(fd, FS_IOC_GETFLAGS, &old);
    f |= old & FS_EXTENT_FL;
    return ioctl(fd, FS_IOC_SETFLAGS, &f);
}
static int setx(int fd, unsigned x, unsigned ext, unsigned proj) {
    struct fsxattr a = {.fsx_xflags = x, .fsx_extsize = ext, .fsx_projid = proj};
    return ioctl(fd, FS_IOC_FSSETXATTR, &a);
}
static int setat(const char *p, unsigned long long x, unsigned ext, unsigned proj, int fl) {
    struct fattr a = {x, ext, 0, proj, 0};
    return syscall(469, AT_FDCWD, p, &a, sizeof a, fl);
}
static void show(const char *w, const char *p) {
    int fd = open(p, O_RDONLY | O_NONBLOCK);
    unsigned f = 0xeeeeeeee;
    int r = ioctl(fd, FS_IOC_GETFLAGS, &f);
    printf("%03d show %s: flags ", ++line, w);
    if (r < 0) printf("%s", strerrorname_np(errno)); else printf("%x", f);
    struct fsxattr x;
    memset(&x, 0xee, sizeof x);
    r = ioctl(fd, FS_IOC_FSGETXATTR, &x);
    if (r < 0) printf(" xattr %s", strerrorname_np(errno));
    else printf(" xattr %x %x %x %x %x %x", x.fsx_xflags, x.fsx_extsize, x.fsx_nextents, x.fsx_projid, x.fsx_cowextsize, x.fsx_pad[7]);
    unsigned char b[32];
    memset(b, 0xee, sizeof b);
    r = syscall(468, AT_FDCWD, p, b, 32, AT_SYMLINK_NOFOLLOW);
    struct fattr *a = (void *)b;
    if (r < 0) printf(" getattr %s", strerrorname_np(errno));
    else printf(" getattr %llx %x %x %x %x %02x", a->xflags, a->ext, a->next, a->proj, a->cow, b[31]);
    struct statx s;
    statx(AT_FDCWD, p, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &s);
    printf(" statx %llx/%llx\n", (unsigned long long)s.stx_attributes & 0x74, (unsigned long long)s.stx_attributes_mask & 0x74);
    if (fd >= 0) close(fd);
}
static void refuse(void) {
    struct timespec omit[2] = {{0, UTIME_OMIT}, {0, UTIME_NOW}}, set[2] = {{1, 0}, {1, 0}};
    R(open("f", O_RDONLY));
    R(open("f", O_WRONLY));
    R(open("f", O_RDWR));
    R(open("f", O_WRONLY | O_APPEND));
    R(open("f", O_WRONLY | O_APPEND | O_TRUNC));
    R(open("f", O_RDONLY | O_TRUNC));
    R(open("f", O_PATH));
    R(access("f", W_OK));
    R(access("f", R_OK));
    R(truncate("f", 0));
    R(chmod("f", 0644));
    R(chown("f", 0, 0));
    R(chown("f", -1, -1));
    R(utimensat(AT_FDCWD, "f", 0, 0));
    R(utimensat(AT_FDCWD, "f", omit, 0));
    R(utimensat(AT_FDCWD, "f", set, 0));
    R(setxattr("f", "user.a", "b", 1, 0));
    R(setxattr("f", "trusted.a", "b", 1, 0));
    R(removexattr("f", "user.a"));
    R(link("f", "l"));
    R(rename("f", "g"));
    R(rename("other", "f"));
    R(renameat2(AT_FDCWD, "other", AT_FDCWD, "f", RENAME_EXCHANGE));
    R(unlink("f"));
}
static void open_fd(int fd) {
    struct timespec set[2] = {{1, 0}, {1, 0}};
    int o = open("other", O_RDONLY);
    R(write(fd, "x", 1));
    R(pwrite(fd, "x", 1, 0));
    R(ftruncate(fd, 3));
    R(fallocate(fd, 0, 0, 10));
    R(fallocate(fd, FALLOC_FL_KEEP_SIZE, 0, 10));
    R(fallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, 0, 10));
    R(fchmod(fd, 0644));
    R(fchown(fd, 0, 0));
    R(futimens(fd, 0));
    R(futimens(fd, set));
    R(fsetxattr(fd, "user.a", "b", 1, 0));
    R(copy_file_range(o, 0, fd, 0, 1, 0));
    R((long)mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0) == -1 ? -1 : 0);
    R((long)mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == -1 ? -1 : 0);
    R((long)mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0) == -1 ? -1 : 0);
    R(fcntl(fd, F_SETFL, O_APPEND));
    R(fcntl(fd, F_SETFL, 0));
    R(fcntl(fd, F_SETFL, O_NONBLOCK));
    close(o);
}
static void mk(const char *p) { int fd = open(p, O_RDWR | O_CREAT, 0600); write(fd, "hello", 5); close(fd); }
int main(void) {
    static char obuf[1 << 16];
    setvbuf(stdout, obuf, _IOFBF, sizeof obuf);
    printf("start\n");
    mkdir("/tmp/m", 0755);
    // With a disk, on ext4; else on tmpfs.
    if (mount("/dev/vda", "/tmp/m", "ext4", 0, 0) < 0)
        mount("t", "/tmp/m", "tmpfs", 0, 0);
    chdir("/tmp/m");
    mk("f"); mk("other"); mkdir("d", 0755); symlink("f", "s"); mkfifo("p", 0600);
    show("file", "f"); show("dir", "d"); show("symlink", "s"); show("fifo", "p"); show("proc", "/proc/self");
    int fd = open("f", O_RDWR), ro = open("f", O_RDONLY), dfd = open("d", O_RDONLY);
    for (int i = 0; i < 32; i++) {
        int r = setfl(fd, 1u << i);
        unsigned g = 0;
        ioctl(fd, FS_IOC_GETFLAGS, &g);
        printf("%03d flag %x: %s %x\n", ++line, 1u << i, r < 0 ? strerrorname_np(errno) : "ok", g);
        setfl(fd, 0);
    }
    for (int i = 0; i < 32; i++) {
        int r = setx(dfd, 1u << i, 0, 0);
        struct fsxattr g = {0};
        ioctl(dfd, FS_IOC_FSGETXATTR, &g);
        printf("%03d xflag %x: %s %x\n", ++line, 1u << i, r < 0 ? strerrorname_np(errno) : "ok", g.fsx_xflags);
        setfl(dfd, 0);
        r = setx(fd, 1u << i, 0, 0);
        printf("%03d xflag file %x: %s", ++line, 1u << i, r < 0 ? strerrorname_np(errno) : "ok");
        setfl(fd, 0);
        r = setat("f", 1ull << i, 0, 0, 0);
        printf(" setattr %s\n", r < 0 ? strerrorname_np(errno) : "ok");
        setfl(fd, 0);
    }
    R(setx(fd, 0, 4096, 0)); R(setx(fd, FS_XFLAG_EXTSIZE, 4096, 0)); R(setx(fd, 0, 0, 5));
    R(setat("f", 0, 4096, 0, 0)); R(setat("f", 0, 0, 5, 0)); R(setat("f", 1ull << 40, 0, 0, 0));
    R(setat("s", 0, 0, 0, 0)); R(setat("s", 0, 0, 0, AT_SYMLINK_NOFOLLOW)); R(setat("p", 0, 0, 0, 0));
    R(setat("nope", 0, 0, 0, 0)); R(setat("/proc/self", 0, 0, 0, 0));
    R(setfl(ro, FS_NODUMP_FL)); show("nodump", "f");
    R(setx(fd, FS_XFLAG_NOATIME, 0, 0)); show("noatime", "f");
    R(setat("f", FS_XFLAG_NODUMP | FS_XFLAG_NOATIME, 0, 0, 0)); show("both", "f");
    R(ioctl(fd, FS_IOC_SETFLAGS, 0)); R(ioctl(fd, FS_IOC_FSSETXATTR, 0)); R(ioctl(fd, FS_IOC_FSGETXATTR, 0));
    R(setfl(dfd, FS_NODUMP_FL | FS_NOATIME_FL | FS_APPEND_FL));
    mk("d/f"); mkdir("d/d", 0755); symlink("x", "d/s"); show("inherit-file", "d/f"); show("inherit-dir", "d/d");
    mkfifo("d/p", 0600); show("inherit-symlink", "d/s"); show("inherit-fifo", "d/p");
    R(unlink("d/f")); R(rename("d/f", "d/g")); R(link("other", "d/l")); R(rename("other", "d/o"));
    R(rmdir("d")); R(rename("d", "e"));
    R(setfl(dfd, FS_IMMUTABLE_FL)); show("dir-immutable", "d");
    R(open("d/new", O_CREAT | O_RDWR, 0600)); R(open("d/f", O_RDWR)); R(mkdir("d/n", 0755)); R(mkdir("d/d", 0755));
    R(symlink("a", "d/n")); R(mknod("d/n", S_IFIFO | 0600, 0)); R(unlink("d/f")); R(unlink("d/none")); R(link("other", "d/n"));
    R(rename("other", "d/n")); R(rename("d/f", "n")); R(open("d", O_TMPFILE | O_RDWR, 0600)); R(chmod("d", 0700));
    R(setfl(dfd, 0));
    mk("other");
    R(setfl(ro, FS_IMMUTABLE_FL)); show("immutable", "f"); refuse(); open_fd(fd);
    R(setfl(ro, 0)); unlink("l"); unlink("f"); unlink("g"); mk("f"); mk("other");
    close(fd); close(ro); fd = open("f", O_RDWR); ro = open("f", O_RDONLY);
    int ap = open("f", O_WRONLY | O_APPEND);
    R(setfl(ro, FS_APPEND_FL)); show("append", "f"); refuse(); open_fd(fd);
    R(write(ap, "x", 1)); R(fcntl(ap, F_SETFL, 0)); R(fcntl(ap, F_SETFL, O_APPEND | O_NONBLOCK));
    R(setfl(ro, 0));
    int m = memfd_create("x", 0);
    R(setfl(m, FS_IMMUTABLE_FL)); R(write(m, "x", 1)); R(setfl(m, 0));
    // A read-only mount, checked before the owner and after the value.
    mkdir("/tmp/ro", 0755);
    mount("t", "/tmp/ro", "tmpfs", 0, 0);
    mk("/tmp/ro/f");
    int rf = open("/tmp/ro/f", O_RDONLY);
    R(mount(0, "/tmp/ro", 0, MS_REMOUNT | MS_RDONLY, 0));
    R(setfl(rf, FS_NODUMP_FL)); R(setat("/tmp/ro/f", 0x80, 0, 0, 0)); R(setx(rf, 0x80, 0, 0));
    R(setx(rf, 4, 0, 0)); R(ioctl(rf, FS_IOC_SETFLAGS, 0)); show("read-only", "/tmp/ro/f");
    close(open("/tmp/u", O_CREAT | O_RDWR, 0666)); chown("/tmp/u", 1000, 1000);
    close(open("/tmp/r", O_CREAT | O_RDWR, 0666)); chmod("/tmp/r", 0666);
    int u = open("/tmp/u", O_RDWR), rt = open("/tmp/r", O_RDWR);
    setresuid(1000, 1000, 1000);
    R(setfl(u, FS_NODUMP_FL)); R(setfl(u, FS_IMMUTABLE_FL)); R(setfl(u, FS_APPEND_FL)); R(setfl(u, 1)); R(setfl(rt, 0)); R(setfl(rt, 1));
    R(setx(u, FS_XFLAG_IMMUTABLE, 0, 0)); R(setx(u, FS_XFLAG_NODUMP, 0, 0)); R(setat("/tmp/u", FS_XFLAG_APPEND, 0, 0, 0)); R(setat("/tmp/r", 0, 0, 0, 0));
    printf("TEST PASS inodeflags\n");
    return 0;
}
