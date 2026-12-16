// tmpfs size and inode limits (Linux shmem): the defaults (half of RAM),
// nr_inodes, and new limits on remount and fspick reconfigure, refused when
// they would limit an unlimited instance or fall below current use.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#define fsopen(n, f) syscall(430, n, f)
#define fsconfig(fd, c, k, v, a) syscall(431, fd, c, k, v, a)
#define fsmount(fd, f, a) syscall(432, fd, f, a)
#define fspick(d, p, f) syscall(433, d, p, f)
static void show(const char *what, long r) {
    if (r < 0)
        printf("%s: %ld %s\n", what, r, strerrorname_np(errno));
    else
        printf("%s: %ld\n", what, r);
}
static void logs(int fd) {
    char b[256];
    int n;
    while ((n = read(fd, b, sizeof b - 1)) > 0) {
        b[n] = 0;
        printf("  log: %s", b);
    }
}
static long memtotal_pages(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    long kb = 0;
    fscanf(f, "MemTotal: %ld", &kb);
    fclose(f);
    return kb / 4;
}
static void sf(const char *what, const char *p) {
    struct statfs s;
    statfs(p, &s);
    long half = memtotal_pages() / 2;
    char b[32], f[32];
    snprintf(b, sizeof b, "%ld", (long)s.f_blocks);
    snprintf(f, sizeof f, "%ld", (long)s.f_files);
    printf("%s: bsize %ld blocks %s free=all %d files %s used %ld\n", what, (long)s.f_bsize,
           s.f_blocks == (unsigned long)half ? "half" : b, s.f_bfree == s.f_blocks,
           s.f_files == (unsigned long)half ? "half" : f, (long)(s.f_files - s.f_ffree));
}
static int mk(const char *d, int n) {
    char p[64];
    int ok = 0;
    for (int i = 0; i < n; i++) {
        snprintf(p, sizeof p, "%s/f%d", d, i);
        int f = open(p, O_CREAT | O_WRONLY, 0644);
        if (f < 0) {
            printf("  create %d: %s\n", i, strerrorname_np(errno));
            break;
        }
        close(f);
        ok++;
    }
    return ok;
}
int main(void) {
    mkdir("/a", 0755);
    mkdir("/b", 0755);
    mkdir("/c", 0755);
    show("mount default", mount("t", "/a", "tmpfs", 0, 0));
    sf("default", "/a");
    show("mount nr_inodes=10", mount("t", "/b", "tmpfs", 0, "nr_inodes=10"));
    sf("ni10", "/b");
    printf("created %d\n", mk("/b", 12));
    sf("ni10 full", "/b");
    show("mkdir full", mkdir("/b/d", 0755));
    show("symlink full", symlink("x", "/b/l"));
    unlink("/b/f0");
    show("mkdir after unlink", mkdir("/b/d", 0755));
    show("remount nr_inodes=5", mount(0, "/b", 0, MS_REMOUNT, "nr_inodes=5"));
    show("remount nr_inodes=20", mount(0, "/b", 0, MS_REMOUNT, "nr_inodes=20"));
    sf("ni20", "/b");
    show("remount nr_inodes=0", mount(0, "/b", 0, MS_REMOUNT, "nr_inodes=0"));
    sf("ni0", "/b");
    show("remount nr_inodes=30", mount(0, "/b", 0, MS_REMOUNT, "nr_inodes=30"));
    show("remount size=8k", mount(0, "/b", 0, MS_REMOUNT, "size=8k"));
    sf("b size 8k", "/b");
    int f = open("/b/big", O_CREAT | O_WRONLY, 0644);
    char buf[4096] = {0};
    show("w1", write(f, buf, 4096));
    show("w2", write(f, buf, 4096));
    show("w3", write(f, buf, 4096));
    close(f);
    show("remount size=4k", mount(0, "/b", 0, MS_REMOUNT, "size=4k"));
    show("remount size=1m", mount(0, "/b", 0, MS_REMOUNT, "size=1m"));
    show("remount mode=0700", mount(0, "/b", 0, MS_REMOUNT, "mode=0700"));
    struct stat st;
    stat("/b", &st);
    printf("b mode %o\n", st.st_mode & 07777);
    show("remount uid=5", mount(0, "/b", 0, MS_REMOUNT, "uid=5"));
    stat("/b", &st);
    printf("b uid %d\n", st.st_uid);
    show("remount bogus", mount(0, "/b", 0, MS_REMOUNT, "bogus=1"));
    show("mount size=0", mount("t", "/c", "tmpfs", 0, "size=0"));
    sf("c unlimited", "/c");
    show("remount c size=1m", mount(0, "/c", 0, MS_REMOUNT, "size=1m"));
    show("remount c size=0", mount(0, "/c", 0, MS_REMOUNT, "size=0"));
    int pk = fspick(AT_FDCWD, "/a", 0);
    show("fspick size 1m", fsconfig(pk, FSCONFIG_SET_STRING, "size", "1m", 0));
    show("fspick nr_inodes 100", fsconfig(pk, FSCONFIG_SET_STRING, "nr_inodes", "100", 0));
    show("fspick mode", fsconfig(pk, FSCONFIG_SET_STRING, "mode", "0700", 0));
    show("fspick uid", fsconfig(pk, FSCONFIG_SET_STRING, "uid", "7", 0));
    show("fspick reconfigure", fsconfig(pk, FSCONFIG_CMD_RECONFIGURE, 0, 0, 0));
    logs(pk);
    close(pk);
    sf("a after", "/a");
    stat("/a", &st);
    printf("a mode %o uid %d\n", st.st_mode & 07777, st.st_uid);
    pk = fspick(AT_FDCWD, "/a", 0);
    show("fspick size 4k", fsconfig(pk, FSCONFIG_SET_STRING, "size", "4k", 0));
    show("fspick nr_inodes 1", fsconfig(pk, FSCONFIG_SET_STRING, "nr_inodes", "1", 0));
    show("fspick reconfigure 2", fsconfig(pk, FSCONFIG_CMD_RECONFIGURE, 0, 0, 0));
    logs(pk);
    close(pk);
    int fs = fsopen("tmpfs", 0);
    show("nr_inodes 1k", fsconfig(fs, FSCONFIG_SET_STRING, "nr_inodes", "1k", 0));
    show("nr_inodes x", fsconfig(fs, FSCONFIG_SET_STRING, "nr_inodes", "x", 0));
    show("nr_inodes -1", fsconfig(fs, FSCONFIG_SET_STRING, "nr_inodes", "-1", 0));
    logs(fs);
    close(fs);
    printf("tmpfslim done\n");
    return 0;
}
