#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
// O_TMPFILE: flags, mode/umask/owner/setgid directory, linkat (through
// /proc/self/fd and AT_EMPTY_PATH, also by an unprivileged non-dumpable
// opener), O_EXCL, the fd link text; unlinked files show " (deleted)".
// Identical to Linux 7.0.
static void st(const char *tag, int fd) { struct stat s; fstat(fd, &s); printf("%s: mode %o nlink %ld uid %d gid %d size %ld\n", tag, s.st_mode, (long)s.st_nlink, s.st_uid, s.st_gid, (long)s.st_size); }
static void lnk(int fd) { char p[64], b[256]; sprintf(p, "/proc/self/fd/%d", fd); int n = readlink(p, b, sizeof b - 1); b[n > 0 ? n : 0] = 0; char *h = strchr(b, '#'); if (h) { char *e = strchr(h, ' '); printf("  link %.*s#N%s\n", (int)(h - b), b, e ? e : ""); } else printf("  link %s\n", b); }
// `tmpfile DIR`: on DIR's filesystem (ext.sh): a linked O_TMPFILE file
// DIR/tmpl and one never linked (freed at close).
static int in_dir(const char *dir) {
    int fd = open(dir, O_TMPFILE | O_RDWR, 0640);
    if (fd < 0) { printf("FAIL open %d\n", errno); return 1; }
    write(fd, "tmpfile-data\n", 13);
    char p[64], dst[256]; sprintf(p, "/proc/self/fd/%d", fd); snprintf(dst, sizeof dst, "%s/tmpl", dir);
    if (linkat(AT_FDCWD, p, AT_FDCWD, dst, AT_SYMLINK_FOLLOW)) { printf("FAIL linkat %d\n", errno); return 1; }
    struct stat s; fstat(fd, &s);
    if (s.st_nlink != 1 || (s.st_mode & 0777) != 0640) { printf("FAIL stat %ld %o\n", (long)s.st_nlink, s.st_mode); return 1; }
    close(fd);
    int un = open(dir, O_TMPFILE | O_RDWR | O_EXCL, 0600);
    write(un, "gone", 4);
    sprintf(p, "/proc/self/fd/%d", un); snprintf(dst, sizeof dst, "%s/never", dir);
    if (linkat(AT_FDCWD, p, AT_FDCWD, dst, AT_SYMLINK_FOLLOW) == 0 || errno != ENOENT) { printf("FAIL excl %d\n", errno); return 1; }
    close(un);
    printf("TEST PASS tmpfile-dir\n");
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1) return in_dir(argv[1]);
    umask(022);
    mkdir("/tmp/t", 0777); chmod("/tmp/t", 0777);
    int fd = open("/tmp/t", O_TMPFILE | O_RDWR, 0666); printf("open %d\n", fd < 0 ? errno : 0); st("tmp", fd); lnk(fd);
    write(fd, "hello", 5);
    printf("rdonly %d\n", open("/tmp/t", O_TMPFILE | O_RDONLY, 0600) < 0 ? errno : 0);
    printf("not dir %d\n", open("/proc/self/exe", O_TMPFILE | O_RDWR, 0600) < 0 ? errno : 0);
    printf("missing %d\n", open("/tmp/nope", O_TMPFILE | O_RDWR, 0600) < 0 ? errno : 0);
    printf("with creat %d\n", open("/tmp/t", O_TMPFILE | O_CREAT | O_RDWR, 0600) < 0 ? errno : 0);
    char p[64]; sprintf(p, "/proc/self/fd/%d", fd);
    printf("linkat proc %d\n", linkat(AT_FDCWD, p, AT_FDCWD, "/tmp/t/named", AT_SYMLINK_FOLLOW) ? errno : 0);
    st("after link", fd); lnk(fd);
    printf("linkat empty %d\n", linkat(fd, "", AT_FDCWD, "/tmp/t/named2", AT_EMPTY_PATH) ? errno : 0);
    st("after link2", fd);
    int ex = open("/tmp/t", O_TMPFILE | O_EXCL | O_WRONLY, 0600); sprintf(p, "/proc/self/fd/%d", ex);
    printf("excl linkat %d\n", linkat(AT_FDCWD, p, AT_FDCWD, "/tmp/t/x", AT_SYMLINK_FOLLOW) ? errno : 0);
    if (!fork()) {
        setresgid(1000, 1000, 1000); setresuid(1000, 1000, 1000);
        int u = open("/tmp/t", O_TMPFILE | O_RDWR, 0640); st("user", u);
        char q[64]; sprintf(q, "/proc/self/fd/%d", u);
        printf("user linkat proc %d\n", linkat(AT_FDCWD, q, AT_FDCWD, "/tmp/t/un", AT_SYMLINK_FOLLOW) ? errno : 0);
        printf("user linkat empty %d\n", linkat(u, "", AT_FDCWD, "/tmp/t/un2", AT_EMPTY_PATH) ? errno : 0);
        _exit(0);
    }
    wait(0);
    struct stat s; stat("/tmp/t/un", &s); printf("un mode %o uid %d\n", s.st_mode, s.st_uid);
    mkdir("/tmp/sg", 02777); chown("/tmp/sg", 0, 1234); chmod("/tmp/sg", 02777);
    int g = open("/tmp/sg", O_TMPFILE | O_RDWR, 02755); st("sgid dir", g);
    umask(077); int m = open("/tmp/t", O_TMPFILE | O_RDWR, 0666); st("umask077", m);
    int d = open("/tmp/t/del", O_CREAT | O_RDWR, 0600); unlink("/tmp/t/del"); lnk(d);
    printf("TEST PASS tmpfile\n");
    return 0;
}
