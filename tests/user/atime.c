// Access times: what updates them, and the relatime rule. On ext4 with a
// disk, else on tmpfs. Expected output recorded on Linux 7.0.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static struct stat b;
static const char *path;

// Age all of a file's times, so that any access is due.
static void old(const char *p) {
    struct timespec t[2] = {{1000, 0}, {2000, 0}};
    utimensat(AT_FDCWD, p, t, AT_SYMLINK_NOFOLLOW);
    path = p;
    usleep(20000);
    lstat(p, &b);
}
static int diff(struct timespec x, struct timespec y) {
    return x.tv_sec != y.tv_sec || x.tv_nsec != y.tv_nsec;
}
static void show(const char *what) {
    struct stat a;
    lstat(path, &a);
    printf("%s: atime %s mtime %s ctime %s\n", what, diff(a.st_atim, b.st_atim) ? "new" : "same",
           diff(a.st_mtim, b.st_mtim) ? "new" : "same", diff(a.st_ctim, b.st_ctim) ? "new" : "same");
    b = a;
    usleep(20000);
}
static void put(const char *p, const char *s) {
    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    write(fd, s, strlen(s));
    close(fd);
}

int main(int argc, char **argv) {
    if (argc > 1)
        return 0;
    setvbuf(stdout, NULL, _IOLBF, 0);
    char buf[4096], l[64];
    mkdir("/tmp/m", 0755);
    if (mount("/dev/vda", "/tmp/m", "ext4", 0, 0) < 0)
        mount("t", "/tmp/m", "tmpfs", 0, 0);
    chdir("/tmp/m");
    put("f", "hello");
    put("empty", "");
    mkdir("d", 0755);
    symlink("f", "s");
    symlink("d", "sd");
    put("d/x", "x");

    int fd = open("f", O_RDWR);
    old("f");
    show("open");
    read(fd, buf, 0);
    show("read 0 bytes");
    read(fd, buf, 2);
    show("read");
    read(fd, buf, 2);
    show("read again");
    pwrite(fd, "J", 1, 0);
    show("write");
    pread(fd, buf, 2, 0);
    show("pread after write");
    pread(fd, buf, 2, 0);
    show("pread again");
    fchmod(fd, 0600);
    show("chmod");
    pread(fd, buf, 2, 0);
    show("pread after chmod");
    old("f");
    pread(fd, buf, 2, 100);
    show("pread at end");
    old("f");
    struct iovec v = {buf, 3};
    preadv(fd, &v, 1, 0);
    show("preadv");
    old("f");
    read(fd, (void *)8, 2);
    show("read fault");
    old("empty");
    int e = open("empty", O_RDONLY);
    read(e, buf, 4);
    show("read empty");

    old("f");
    int na = open("f", O_RDONLY | O_NOATIME);
    read(na, buf, 2);
    show("read O_NOATIME");
    fcntl(na, F_SETFL, 0);
    read(na, buf, 2);
    show("read O_NOATIME off");

    old("f");
    void *p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    show("mmap");
    old("f");
    *(volatile char *)p;
    show("touch mapping");
    munmap(p, 4096);

    int out = open("out", O_CREAT | O_RDWR, 0644), pp[2];
    pipe(pp);
    off_t z = 0;
    old("f");
    sendfile(out, fd, &z, 4);
    show("sendfile");
    old("f");
    z = 0;
    splice(fd, &z, pp[1], NULL, 4, 0);
    show("splice");
    old("f");
    z = 0;
    copy_file_range(fd, &z, out, NULL, 4, 0);
    show("copy_file_range");
    old("f");
    posix_fadvise(fd, 0, 0, POSIX_FADV_WILLNEED);
    readahead(fd, 0, 4096);
    show("readahead");
    old("f");
    struct stat st;
    stat("f", &st);
    lseek(fd, 0, SEEK_SET);
    fsync(fd);
    show("stat");

    old("d");
    int d = open("d", O_RDONLY | O_DIRECTORY);
    show("open dir");
    getdents64(d, buf, sizeof buf);
    show("getdents");
    old("d");
    getdents64(d, buf, sizeof buf);
    show("getdents at end");
    old("d");
    lseek(d, 0, SEEK_SET);
    getdents64(d, buf, 1);
    show("getdents too small");
    old("d");
    stat("d/x", &st);
    show("lookup in dir");

    old("s");
    lstat("s", &st);
    show("lstat link");
    readlink("s", l, sizeof l);
    show("readlink");
    old("s");
    stat("s", &st);
    show("follow link");
    old("sd");
    stat("sd/x", &st);
    show("follow link inside");
    old("f");
    stat("s", &st);
    show("link target");

    mkfifo("p", 0600);
    int r = open("p", O_RDWR | O_NONBLOCK);
    old("p");
    write(r, "abc", 3);
    show("fifo write");
    read(r, buf, 2);
    show("fifo read");
    old("p");
    read(r, buf, 2);
    show("fifo read rest");
    old("p");
    read(r, buf, 2);
    show("fifo read empty");

    // An open FIFO has its file's attributes.
    struct stat fs;
    stat("p", &st);
    fstat(r, &fs);
    printf("fifo fstat: %s mode %o\n",
           st.st_dev == fs.st_dev && st.st_ino == fs.st_ino ? "same file" : "another", fs.st_mode);
    fchmod(r, 0640);
    fchown(r, 5, 6);
    stat("p", &st);
    printf("fifo fchmod: mode %o owner %d %d\n", st.st_mode, st.st_uid, st.st_gid);

    // Run a copy of this program.
    int self = open("/proc/self/exe", O_RDONLY), n;
    int c = open("prog", O_CREAT | O_WRONLY, 0755);
    while ((n = read(self, buf, sizeof buf)) > 0)
        write(c, buf, n);
    close(c);
    old("prog");
    if (fork() == 0) {
        execl("prog", "prog", "x", NULL);
        _exit(1);
    }
    int ws;
    wait(&ws);
    show(ws ? "exec failed" : "exec");
    put("sh", "#!/tmp/m/prog x\n");
    chmod("sh", 0755);
    old("sh");
    if (fork() == 0) {
        execl("sh", "sh", NULL);
        _exit(1);
    }
    wait(&ws);
    show(ws ? "script failed" : "script");

    // The inode's noatime flag, inherited from the directory too.
    int fl = 0x80;
    old("f");
    ioctl(fd, 0x40086602, &fl); // FS_IOC_SETFLAGS
    lstat("f", &b);
    pread(fd, buf, 2, 0);
    show("read with noatime flag");
    fl = 0;
    ioctl(fd, 0x40086602, &fl);
    lstat("f", &b);
    pread(fd, buf, 2, 0);
    show("read without noatime flag");
    fl = 0x80;
    ioctl(d, 0x40086602, &fl);
    put("d/y", "y");
    int y = open("d/y", O_RDONLY);
    old("d/y");
    read(y, buf, 1);
    show("read of inherited noatime");
    close(y);
    old("d");
    closedir(({ DIR *q = opendir("d"); readdir(q); q; }));
    show("list with noatime flag");

    // Read-only: nothing is written.
    old("f");
    close(fd); close(e); close(na); close(out); close(r); close(d);
    mount(NULL, "/tmp/m", NULL, MS_REMOUNT | MS_RDONLY, NULL);
    fd = open("f", O_RDONLY);
    read(fd, buf, 2);
    show("read on read-only");
    close(fd);
    chdir("/");
    umount("/tmp/m");
    puts("TEST PASS atime");
    return 0;
}
