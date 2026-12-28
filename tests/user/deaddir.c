// Removed directories, O_CREAT on directories, and the order names are listed in.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
static void say(const char *w, long r) { printf("  %s: %s\n", w, r < 0 ? strerrorname_np(errno) : "ok"); }
static void mk(const char *n) { close(open(n, O_CREAT | O_WRONLY, 0644)); }
static void list(const char *w) { DIR *d = opendir("."); struct dirent *e; printf("  %s:", w); while ((e = readdir(d))) if (e->d_name[0] != '.') printf(" %s", e->d_name); puts(""); closedir(d); }
static void try(const char *p, int f, const char *w) { int r = open(p, f, 0644); say(w, r); if (r >= 0) close(r); }
static volatile int stop, seen, missing;
static void *lister(void *x) { while (!stop) { DIR *d = opendir("."); struct dirent *e; int n = 0; while ((e = readdir(d))) n += !strcmp(e->d_name, "t"); closedir(d); if (!n) missing++; seen++; } return 0; }
static volatile int made;
static void *maker(void *x) { char p[32]; while (!stop) { int d = open("r", O_RDONLY | O_DIRECTORY); if (d < 0) continue; int f = openat(d, "in", O_CREAT | O_EXCL | O_WRONLY, 0600); if (f >= 0) { made++; struct stat s; if (fstat(d, &s) || !s.st_nlink) missing++; close(f), unlinkat(d, "in", 0); } close(d); } return 0; }
static void all(const char *fs) {
    printf("case: a removed directory on %s\n", fs); mk("a"), mkdir("d", 0755), mkdir("e", 0755), mkdir("e/s", 0755); int d = open("d", O_RDONLY | O_DIRECTORY); rmdir("d"); struct stat s; fstat(d, &s); printf("  links %d\n", (int)s.st_nlink);
    say("rename into it", renameat(AT_FDCWD, "a", d, "a")); say("exchange with it", syscall(SYS_renameat2, AT_FDCWD, "a", d, "a", 2)); say("a directory", renameat(AT_FDCWD, "e/s", d, "s")); say("mkdir", mkdirat(d, "x", 0755)); say("symlink", symlinkat("x", d, "x")); say("mknod", mknodat(d, "x", S_IFIFO | 0600, 0)); say("link", linkat(AT_FDCWD, "a", d, "x", 0)); int f = openat(d, "x", O_CREAT | O_RDWR, 0600); say("create", f); f = openat(d, ".", O_TMPFILE | O_RDWR, 0600); say("O_TMPFILE", f); say("rename from it", renameat(d, "a", AT_FDCWD, "b")); say("open", openat(d, "x", O_RDONLY)); say("open .", openat(d, ".", O_RDONLY)); say("open ..", openat(d, "..", O_RDONLY)); fchdir(d); struct sockaddr_un u = {AF_UNIX, "x"}; say("bind", bind(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&u, sizeof u)); say("mkdir . in it", mkdir(".", 0755)); { DIR *q = fdopendir(d); struct dirent *e; int n = 0; while ((e = readdir(q))) n++; printf("  entries %d\n", n); char b[512]; lseek(dirfd(q), 0, 0); say("getdents", syscall(SYS_getdents64, dirfd(q), b, 512)); closedir(q); } chdir(".."); chdir(!strcmp(fs, "tmpfs") ? "/tmp/w" : "/d/w");
    printf("case: O_CREAT on %s\n", fs); mkdir("d", 0755), symlink("d", "l"), symlink("a", "la"), symlink("none", "ln"), symlink("none/", "lns"); try("d", O_CREAT | O_RDONLY, "a directory"); try("d", O_CREAT | O_RDWR, "to write"); try("d", O_CREAT | O_EXCL | O_RDONLY, "exclusive"); try("d", O_CREAT | O_RDONLY | O_NOFOLLOW, "no follow"); try("d/", O_CREAT | O_RDONLY, "slash"); try("d/.", O_CREAT | O_RDONLY, "dot"); try("d/.", O_CREAT | O_EXCL | O_RDONLY, "dot, exclusive"); try("d/..", O_CREAT | O_EXCL | O_RDONLY, "dots, exclusive"); try("/", O_CREAT | O_RDONLY, "root"); try("a/", O_CREAT | O_RDONLY, "a file with a slash"); try("a/", O_CREAT | O_EXCL | O_RDONLY, "exclusive too"); try("new/", O_CREAT | O_RDONLY, "a new one with a slash"); try("l", O_CREAT | O_RDONLY, "a link to a directory"); try("l", O_CREAT | O_RDONLY | O_NOFOLLOW, "no follow"); try("la", O_CREAT | O_RDONLY | O_NOFOLLOW, "a link to a file, no follow"); try("la", O_CREAT | O_EXCL | O_RDONLY, "exclusive"); try("ln", O_CREAT | O_EXCL | O_RDONLY, "a dangling link, exclusive"); try("lns", O_CREAT | O_RDONLY, "one with a slash"); try("ln", O_CREAT | O_RDONLY, "a dangling link"); say("which made", access("none", F_OK)); try("d", O_CREAT | O_PATH, "O_PATH"); try("d", O_CREAT | O_EXCL | O_PATH, "O_PATH, exclusive"); try("nn", O_CREAT | O_PATH, "O_PATH of nothing"); try("d", O_TMPFILE | O_RDWR | O_PATH, "O_PATH and O_TMPFILE"); try("d", O_CREAT | O_TRUNC | O_RDONLY, "O_TRUNC"); char n[300]; memset(n, 'n', 299), n[299] = 0; try(n, O_CREAT | O_RDWR, "too long"); say("mkdir too long", mkdir(n, 0755)); say("symlink too long", symlink("x", n)); say("link too long", link("a", n)); say("rename to too long", rename("a", n)); say("rename from it", rename(n, "a")); say("rename nothing to it", rename("zz", n)); say("unlink it", unlink(n)); say("rmdir it", rmdir(n)); { static char t[5000]; memset(t, 'x', 4999); t[4095] = 0; say("a long symlink", symlink(t, "lo")); t[4095] = 'x', t[4096] = 0; say("a longer one", symlink(t, "lo2")); unlink("lo"); } say("mkdir under a file", mkdir("a/x", 0755)); say("mkdir under nothing", mkdir("zz/x", 0755)); say("mkdir of nothing", mkdir("", 0755)); say("mkdir of the root", mkdir("/", 0755)); say("symlink with a slash", symlink("x", "zz/")); say("symlink there, slash", symlink("x", "a/")); say("link with a slash", link("a", "zz/")); say("link a/ ", link("a/", "zz")); say("empty symlink", symlink("", "zz")); say("mkdir on a dangling link", mkdir("lns", 0755)); say("mkdir on it with a slash", mkdir("lns/", 0755));
    printf("case: order on %s\n", fs); mkdir("o", 0755), chdir("o"); mk("t"), mk("u"), mk("v"), mk("w"), mk("x"); int tm = !strcmp(fs, "tmpfs"); if (tm) { list("made"); rename("x", "u"); list("x over u"); rename("t", "z"); list("t to z"); syscall(SYS_renameat2, AT_FDCWD, "z", AT_FDCWD, "w", 2); list("z and w swapped"); rename("v", "v2"); list("v to v2"); mk("v"); list("v again"); link("w", "k"), rename("k", "w"); list("a link over itself"); syscall(SYS_renameat2, AT_FDCWD, "u", AT_FDCWD, "q", 4); list("u to q, whiteout"); }
    { pthread_t p; stop = seen = missing = 0; mk("t"); char b[8]; for (int i = 0; i < 60; i++) sprintf(b, "f%d", i), mk(b); pthread_create(&p, 0, lister, 0); while (!seen) ; for (int i = 0; i < 3000; i++) mk("n"), rename("n", "t"); stop = 1, pthread_join(p, 0); if (tm) printf("  listed without it: %s\n", missing ? "yes" : "never"); } chdir("..");
    printf("case: a race on %s\n", fs); { pthread_t p; stop = made = missing = 0; pthread_create(&p, 0, maker, 0); for (int i = 0; i < 6000; i++) mkdir("r", 0755), rmdir("r"); stop = 1, pthread_join(p, 0); unlink("r/in"), rmdir("r"); printf("  a file in a removed directory: %s\n", missing ? "yes" : "never"); }
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); umask(022); mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0); mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0); mkdir("/tmp/w", 0755), chdir("/tmp/w"); if (!fork()) all("tmpfs"), _exit(0); wait(0);
    mkdir("/dev", 0755), mknod("/dev/vda", S_IFBLK | 0600, 0xfe00); mkdir("/d", 0755);
    if (mount("/dev/vda", "/d", "ext4", 0, 0)) printf("mount %m\n"); else { mkdir("/d/w", 0755), chdir("/d/w"); if (!fork()) all("ext4"), _exit(0); wait(0); chdir("/"); if (umount("/d")) printf("umount %m\n"); }
    if (!mount("/dev/vda", "/d", "ext4", 0, 0) && !access("/d/big", F_OK)) { chdir("/d"), mkdir("s", 0755), mkdir("s/x", 0755); puts("case: indexed directories"); say("move", rename("big", "s/big")); say("swap", syscall(SYS_renameat2, AT_FDCWD, "big2", AT_FDCWD, "s/x", 2)); say("there", access("s/x/f2999", F_OK)); say("there", access("s/big/f1", F_OK)); say("up", access("s/big/../x", F_OK)); say("make", mkdir("s/big/new", 0755)); say("move back", rename("s/big", "big")); chdir("/"); say("unmounted", umount("/d")); }
    puts("TEST PASS deaddir"); return 0;
}
