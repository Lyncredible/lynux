// What ids unknown to a filesystem's user namespace may do in it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
static volatile int *step;
static char root[64];
static void put(const char *p, const char *v) { int f = open(p, O_WRONLY); if (f < 0 || write(f, v, strlen(v)) < 0) printf("  write %s: %m\n", p); close(f); }
static void until(int n) { while (*step < n) usleep(1000); }
static const char *res(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static void show(const char *what, const char *n, long r) {
    struct stat s; printf("  %s: %s", what, res(r)); if (!lstat(n, &s)) printf(", there: %o %d:%d", s.st_mode, s.st_uid, s.st_gid); puts("");
}
static void all(const char *who, const char *dir) {
    printf("case: %s in %s\n", who, dir);
    long f; int s = socket(AF_UNIX, SOCK_STREAM, 0); struct sockaddr_un a = {AF_UNIX, "sock"};
    f = open("new", O_CREAT | O_RDWR, 0666); show("create", "new", f); if (f >= 0) close(f);
    f = open("old", O_CREAT | O_RDWR, 0666); show("open with O_CREAT what is there", "old", f); if (f >= 0) printf("  write %s\n", res(write(f, "x", 1))), close(f);
    f = open("old", O_CREAT | O_EXCL | O_RDWR, 0666); show("exclusive create of it", "old", f); if (f >= 0) close(f);
    f = open(".", O_TMPFILE | O_RDWR, 0666); show("O_TMPFILE", "none", f); if (f >= 0) close(f);
    show("mkdir", "dir", mkdir("dir", 0777)); show("mkdir of what is there", "old", mkdir("old", 0777)); show("symlink", "sym", symlink("x", "sym")); show("mkfifo", "fifo", mkfifo("fifo", 0666));
    show("mknod of a device", "null", mknod("null", S_IFCHR | 0666, 0x103)); show("bind", "sock", bind(s, (void *)&a, sizeof a)); show("link", "hard", link("old", "hard"));
    show("rename", "moved", rename("mv", "moved")); show("exchange", "old", syscall(SYS_renameat2, AT_FDCWD, "old", AT_FDCWD, "moved", 2)); show("whiteout", "moved", syscall(SYS_renameat2, AT_FDCWD, "moved", AT_FDCWD, "white", 4));
    show("chmod", "old", chmod("old", 0640)); show("chown to itself", "old", chown("old", geteuid(), getegid())); show("chown to 1000", "old", chown("old", 1000, 1000)); show("chown to 70000", "old", chown("old", 70000, -1)); show("chown to -1", "old", chown("old", -1, -1));
    show("times now", "old", utimensat(AT_FDCWD, "old", NULL, 0)); show("truncate", "old", truncate("old", 0)); show("setxattr user", "old", setxattr("old", "user.a", "b", 1, 0)); show("setxattr trusted", "old", setxattr("old", "trusted.a", "b", 1, 0));
    show("unlink", "old", unlink("old")); show("rmdir", "sub", rmdir("sub")); close(s), fflush(stdout);
}
static void fill(const char *d, int uid) {
    char p[80]; sprintf(p, "/m/%s", d), mkdir(p, 0777), chmod(p, 0777); if (uid) chown(p, uid, uid);
    static const char *const n[] = {"old", "mv"}; for (int i = 0; i < 2; i++) { sprintf(p, "/m/%s/%s", d, n[i]), close(open(p, O_CREAT | O_RDWR, 0666)), chmod(p, 0666); if (uid) chown(p, uid, uid); }
    sprintf(p, "/m/%s/sub", d), mkdir(p, 0777);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); umask(0); mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0); mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0); mkdir("/tmp/m", 0777); mkdir("/m", 0777), mount("t", "/m", "tmpfs", 0, 0);
    step = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0); int st;
    int k = fork(); if (!k) {
        unshare(CLONE_NEWUSER | CLONE_NEWNS); *step = 1, until(2);
        if (setresgid(0, 0, 0) || setresuid(0, 0, 0)) printf("  ids %m\n");
        if (mount("u", "/m", "tmpfs", 0, "mode=777")) printf("  mount %m\n");
        fill("a", 0), fill("b", 0), fill("c", 5), fill("d", 0), fill("e", 0), fill("f", 0), chmod("/m/f", 02777), chown("/m/f", 0, 5); mkdir("/m/s", 01777), fill("s/x", 0); *step = 3, until(4), _exit(0);
    }
    until(1); char p[64]; sprintf(p, "/proc/%d/uid_map", k), put(p, "0 100000 1000\n"); sprintf(p, "/proc/%d/gid_map", k), put(p, "0 100000 1000\n"); *step = 2, until(3);
    strcpy(root, "/m");
    struct { const char *who, *dir; int uid, gid, drop; } t[] = {{"root", "a", 0, 0, 0}, {"an unknown user", "b", 1000, 1000, 1}, {"a known user", "c", 100005, 100005, 1}, {"a known user of an unknown group", "d", 100005, 1000, 1}, {"root with known fsuid and fsgid", "e", -1, -1, 0}, {"a known user of an unknown group, setgid directory", "f", 100005, 1000, 1}};
    for (int i = 0; i < 6; i++) {
        int c = fork(); if (!c) { char d[128]; snprintf(d, sizeof d, "%s/%s", root, t[i].dir); { char ns[64]; sprintf(ns, "/proc/%d/ns/mnt", k); if (setns(open(ns, O_RDONLY), CLONE_NEWNS)) printf("  setns %m\n"); } if (chdir(d)) printf("  chdir %m\n"); if (t[i].drop) setresgid(t[i].gid, t[i].gid, t[i].gid), setresuid(t[i].uid, t[i].uid, t[i].uid); else if (t[i].uid) setfsgid(100000), setfsuid(100000); all(t[i].who, t[i].dir), _exit(0); }
        waitpid(c, &st, 0);
    }
    *step = 4, waitpid(k, &st, 0); puts("TEST PASS idmapfs"); return 0;
}
