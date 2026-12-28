// The order of errors when names are made: unknown ids, permissions, read-only mounts, what is there.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
static void say(const char *w, long r) { int e = errno; printf("  %s: %s\n", w, r >= 0 ? "ok" : e == EOVERFLOW ? "EOVERFLOW" : e == EACCES ? "EACCES" : e == EPERM ? "EPERM" : e == EROFS ? "EROFS" : e == EEXIST ? "EEXIST" : e == EADDRINUSE ? "EADDRINUSE" : strerror(e)); }
static void put(const char *p, const char *s) { int f = open(p, O_WRONLY); if (write(f, s, strlen(s)) < 0) perror(p); close(f); }
static void all(const char *d) {
    char p[64], q[64]; int r;
#define P(n) (snprintf(p, 64, "%s/%s", d, n), p)
    r = open(P("n1"), O_CREAT | O_RDWR, 0666); say("create", r);
    r = open(d, O_TMPFILE | O_RDWR, 0666); say("O_TMPFILE", r);
    r = mkdir(P("n2"), 0777); say("mkdir", r);
    r = symlink("x", P("n3")); say("symlink", r);
    r = mknod(P("n4"), S_IFIFO | 0666, 0); say("fifo", r);
    r = mknod(P("n5"), S_IFCHR | 0666, makedev(1, 3)); say("device", r);
    r = mknod(P("n6"), S_IFCHR | 0666, 0); say("character device 0:0", r);
    r = mknod(P("n7"), S_IFBLK | 0666, 0); say("block device 0:0", r);
    snprintf(q, 64, "%s/old", d); r = link(q, P("n8")); say("link", r);
    r = rename(q, P("n9")); say("rename", r);
    struct sockaddr_un a = {AF_UNIX}; snprintf(a.sun_path, 100, "%s/n10", d);
    r = bind(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&a, sizeof a); say("bind", r);
    strcpy(a.sun_path + strlen(d), "/old"); r = bind(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&a, sizeof a); say("bind to what is there", r);
    snprintf(q, 64, "%s/x", d); snprintf(p, 64, "%s/there", d);
    say("mkdir of what is there", mkdir(p, 0777)); say("symlink to be there", symlink("x", p)); say("fifo there", mknod(p, S_IFIFO | 0666, 0)); say("device there", mknod(p, S_IFCHR | 0666, makedev(1, 3))); say("link there", link(p, p)); say("exclusive create there", open(p, O_CREAT | O_EXCL | O_RDWR, 0666)); say("open to write with O_CREAT there", open(p, O_CREAT | O_RDWR, 0666)); say("open to read with O_CREAT there", open(p, O_CREAT | O_RDONLY, 0666));
    say("rename over it", rename(q, p)); say("rename from it", rename(p, q)); say("rename back", rename(q, p)); say("unlink what isn't", unlink(q)); say("rmdir what isn't", rmdir(q)); say("rmdir of a file", rmdir(p)); say("unlink", unlink(p)); say("mkdir of .", mkdir(d, 0777)); snprintf(q, 64, "%s/.", d); say("mkdir of /.", mkdir(q, 0777)); snprintf(q, 64, "%s/zz/", d); say("fifo with a slash", mknod(q, S_IFIFO | 0666, 0)); say("mkdir with a slash", mkdir(q, 0777)); say("rename noreplace over .", syscall(SYS_renameat2, AT_FDCWD, p, AT_FDCWD, d, 1));
    fflush(stdout);
}
static void as(int id, const char *name, const char *d) { printf("case: %s in %s\n", name, d); fflush(stdout); if (!fork()) { syscall(SYS_setgroups, 0, 0); if (id) { if (syscall(SYS_setresgid, id, id, id) | syscall(SYS_setresuid, id, id, id)) perror("setid"); } all(d); _exit(0); } wait(0); }
int main() {
    if (!fork()) {
        umask(0); mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0); mkdir("/m", 0777), mkdir("/r", 0777), mkdir("/i", 0777);
        int a[2], b[2]; char c; pipe(a), pipe(b);
        int k = fork();
        if (!k) { unshare(CLONE_NEWUSER | CLONE_NEWNS); write(a[1], "x", 1), read(b[0], &c, 1);
            /* ids 0..9 are 100000..100009 */
            syscall(SYS_setresgid, 0, 0, 0), syscall(SYS_setresuid, 0, 0, 0);
            if (mount("t", "/m", "tmpfs", 0, 0) | mount("t", "/r", "tmpfs", 0, 0)) perror("mount");
            mkdir("/m/open", 0777), mkdir("/m/shut", 0755), mkdir("/r/open", 0777);
            close(open("/m/open/old", O_CREAT | O_RDWR, 0666)), close(open("/m/open/there", O_CREAT | O_RDWR, 0666)), close(open("/m/shut/old", O_CREAT | O_RDWR, 0666)), close(open("/m/shut/there", O_CREAT | O_RDWR, 0666)), close(open("/r/open/old", O_CREAT | O_RDWR, 0666)), close(open("/r/open/there", O_CREAT | O_RDWR, 0666));
            mount(0, "/r", 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0);
            write(a[1], "x", 1), read(b[0], &c, 1); _exit(0); }
        read(a[0], &c, 1); char p[64];
        sprintf(p, "/proc/%d/uid_map", k), put(p, "0 100000 10"), sprintf(p, "/proc/%d/gid_map", k), put(p, "0 100000 10"); write(b[1], "x", 1), read(a[0], &c, 1);
        sprintf(p, "/proc/%d/ns/mnt", k); setns(open(p, O_RDONLY), CLONE_NEWNS);
        as(5000, "an unknown user", "/m/open"); as(5000, "an unknown user", "/m/shut"); as(100005, "a known user", "/m/shut"); as(100005, "a known user", "/m/open"); as(5000, "an unknown user", "/r/open"); as(0, "root", "/m/shut"); as(0, "root", "/r/open"); as(100005, "a known user", "/r/open");
        write(b[1], "x", 1), waitpid(k, 0, 0); puts("TEST PASS idmapord"); fflush(stdout); _exit(0);
    }
    wait(0); syscall(SYS_reboot, 0xfee1dead, 672274793, 0x4321fedc, 0); return 0;
}
