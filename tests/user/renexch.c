// renameat2: exchange, whiteout and no-replace, and that names never vanish.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define NOREPLACE 1
#define EXCHANGE 2
#define WHITEOUT 4
static int rn(const char *a, const char *b, int f) { return syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, f); }
static const char *er(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static void mk(const char *n, const char *s) { int f = open(n, O_CREAT | O_TRUNC | O_WRONLY, 0644); write(f, s, strlen(s)); close(f); }
static void see(const char *n) {
    struct stat s; if (lstat(n, &s)) { printf("    %s %s\n", n, er(-1)); return; }
    printf("    %s %o links %d", n, s.st_mode, (int)s.st_nlink);
    if (S_ISREG(s.st_mode)) { char b[32] = ""; int f = open(n, O_RDONLY); read(f, b, 31); close(f); printf(" '%s'", b); }
    if (S_ISLNK(s.st_mode)) { char b[32] = ""; readlink(n, b, 31); printf(" -> %s", b); }
    if (S_ISCHR(s.st_mode)) printf(" rdev %lx", (long)s.st_rdev);
    if (S_ISDIR(s.st_mode)) { char p[64]; struct stat u, v; snprintf(p, 64, "%s/..", n); stat(p, &u); snprintf(p, 64, "%s", n); char *q = strrchr(p, '/'); if (q) *q = 0; else strcpy(p, "."); stat(p, &v); printf(" parent %s", u.st_ino == v.st_ino ? "right" : "wrong"); }
    puts("");
}
static void go(const char *a, const char *b, int f) { int r = rn(a, b, f); printf("  %s %s %d: %s\n", a, b, f, er(r)); see(a), see(b); }
static int in;
static void events(void) { char b[4096] __attribute__((aligned(8))); int n = read(in, b, sizeof b); unsigned ck[16]; int k = 0; for (int i = 0; i < n;) { struct inotify_event *e = (void *)(b + i); int c = 0; if (e->cookie) { for (c = 0; c < k; c++) if (ck[c] == e->cookie) break; if (c == k) ck[k++] = e->cookie; c++; } printf("    event %d %x cookie %d %s\n", e->wd, e->mask, c, e->len ? e->name : ""); i += sizeof *e + e->len; } }
static volatile int stop, gone, odd, seen;
static void *reader(void *x) { while (!stop) { char b[8] = ""; int f = open(x, O_RDONLY); if (f < 0) { gone++; continue; } if (read(f, b, 7) != 4 || (strcmp(b, "aaaa") && strcmp(b, "bbbb"))) odd++; close(f); seen++; } return 0; }
static void *lister(void *x) { while (!stop) { DIR *d = opendir("."); struct dirent *e; int n = 0; while ((e = readdir(d))) if (!strcmp(e->d_name, x)) n++; closedir(d); seen++; } return 0; }
static void race(int how, int n) { stop = gone = odd = seen = 0; mk("t", "aaaa"), mk("u", "bbbb"); pthread_t a, b; pthread_create(&a, 0, reader, "t"), pthread_create(&b, 0, how == 1 ? reader : lister, how == 1 ? "u" : "t"); while (!seen) ; for (int i = 0; i < n; i++) { if (how == 0) { mk("w", i & 1 ? "aaaa" : "bbbb"); if (rn("w", "t", 0)) odd++; } else if (rn("t", "u", EXCHANGE)) odd++; } stop = 1; pthread_join(a, 0), pthread_join(b, 0); printf("  %s: missing %d, odd %d\n", how ? "exchange" : "replace", gone, odd); unlink("t"), unlink("u"); }
static int same(struct timespec a, struct timespec b) { return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec; }
static void all(const char *fs) {
    printf("case: files on %s\n", fs); mk("a", "one"), mk("b", "two"); go("a", "b", EXCHANGE); go("a", "a", EXCHANGE); go("a", "none", EXCHANGE); go("none", "a", EXCHANGE); link("a", "l"); go("a", "l", EXCHANGE); go("a", "l", 0); unlink("l");
    symlink("x", "s"); go("a", "s", EXCHANGE); go("a", "s", EXCHANGE);
    printf("case: directories on %s\n", fs); mkdir("d", 0755), mkdir("d/sub", 0755), mkdir("e", 0755), mk("d/f", "in d"), mk("e/f", "in e"); see("d"), see("e"); go("d", "e", EXCHANGE); go("d", "e", EXCHANGE); go("d/sub", "a", EXCHANGE); see("d"); go("d/sub", "a", EXCHANGE); go("d/sub", "e", EXCHANGE); see("d"), see("."); go("d/sub", "e", EXCHANGE); go("d/f", "e/f", EXCHANGE); mkdir("e/sub", 0755); go("d/sub", "e/sub", EXCHANGE); see("d"), see("e"); go("d/f", "e/sub", EXCHANGE); see("d"), see("e"); go("d/f", "e/sub", EXCHANGE);
    printf("case: loops on %s\n", fs); mkdir("d/sub/deep", 0755); static const int fl[] = {0, EXCHANGE, NOREPLACE}; for (int i = 0; i < 3; i++) { go("d", "d/sub/x", fl[i]); go("d", "d/sub/deep", fl[i]); go("d/sub/deep", "d", fl[i]); go("d/f", "d", fl[i]); go("d", "d/f", fl[i]); go("d", "d/sub", fl[i]); go("d/sub", "d", fl[i]); go("d/.", "a", fl[i]); go("a", "d/..", fl[i]); }
    printf("case: others on %s\n", fs); go("a", "b", NOREPLACE); go("a", "c", NOREPLACE); go("c", "a", NOREPLACE); go("none", "b", NOREPLACE); go("a", "b", NOREPLACE | EXCHANGE); go("a", "b", WHITEOUT | EXCHANGE); go("a", "b", 8); go("a", "e", 0); go("e", "a", 0); go("d", "e", 0); go("a/", "b", 0); go("a", "b/", 0); go("a/", "b", EXCHANGE); go("a", "b/", EXCHANGE); go("a", "e/", EXCHANGE); go("a/", "e", EXCHANGE); go("d/", "e/", EXCHANGE); go("d/", "e/", EXCHANGE); go("a", "c/", 0); go("e", "g/", 0); go("g/", "e", 0);
    go("a", "c", WHITEOUT); unlink("a"); go("c", "a", 0); go("a", "b", WHITEOUT); unlink("a"), go("b", "a", 0), mk("b", "two");
    printf("case: open files on %s\n", fs); { int f = open("a", O_RDWR), g = open("d/f", O_RDWR), h = open("e", O_RDONLY | O_DIRECTORY); go("a", "d/f", EXCHANGE); char p[64], b[128]; int q[] = {f, g, h}; go("e", "d/sub", EXCHANGE); for (int i = 0; i < 3; i++) { sprintf(p, "/proc/self/fd/%d", q[i]); int n = readlink(p, b, 127); b[n < 0 ? 0 : n] = 0; printf("    %s\n", b); } go("a", "d/f", EXCHANGE), go("e", "d/sub", EXCHANGE); close(f), close(g), close(h); }
    printf("case: events on %s\n", fs); { in = inotify_init1(IN_NONBLOCK); inotify_add_watch(in, ".", IN_ALL_EVENTS & ~(IN_OPEN | IN_ACCESS | IN_CLOSE)); inotify_add_watch(in, "d", IN_ALL_EVENTS & ~(IN_OPEN | IN_ACCESS | IN_CLOSE)); inotify_add_watch(in, "a", IN_MOVE_SELF | IN_ATTRIB | IN_DELETE_SELF); inotify_add_watch(in, "d/f", IN_MOVE_SELF | IN_ATTRIB | IN_DELETE_SELF); rn("a", "d/f", EXCHANGE); events(); rn("a", "d/f", EXCHANGE); events(); rn("a", "b", EXCHANGE); events(); rn("e", "a", EXCHANGE); events(); rn("e", "a", EXCHANGE); events(); rn("a", "a", EXCHANGE); puts("    itself"), events(); rn("a", "c", WHITEOUT); puts("    whiteout"), events(); unlink("a"), rn("c", "a", 0); events(); close(in); }
    printf("case: times on %s\n", fs); { struct stat o[4], n[4]; static const char *const w[] = {"a", "d/f", ".", "d"}; for (int k = 0; k < 2; k++) { for (int i = 0; i < 4; i++) stat(w[k && i < 2 ? !i : i], o + i); usleep(30000); rn("a", "d/f", EXCHANGE); for (int i = 0; i < 4; i++) stat(w[k || i > 1 ? i : !i], n + i); if (k) { struct stat t = n[0]; } printf("   "); for (int i = 0; i < 4; i++) { struct stat *a = &n[i], *b = 0; for (int j = 0; j < 4; j++) if (o[j].st_ino == a->st_ino) b = o + j; printf(" %s mtime %s ctime %s;", w[i], same(a->st_mtim, b->st_mtim) ? "kept" : "new", same(a->st_ctim, b->st_ctim) ? "kept" : "new"); } puts(""); } }
    { struct stat o, n, x, y; stat("a", &o), stat("b", &x); int f = open("b", O_RDONLY); usleep(30000); rn("a", "d/n", 0), stat("d/n", &n); printf("    renamed: ctime %s", same(o.st_ctim, n.st_ctim) ? "kept" : "new"); usleep(30000); rn("d/n", "b", 0); fstat(f, &y); printf(", replaced: ctime %s links %d\n", same(x.st_ctim, y.st_ctim) ? "kept" : "new", (int)y.st_nlink); close(f); mk("a", "two"); rename("b", "b2"), rename("b2", "b"), mk("b", "one"); }
    printf("case: sticky on %s\n", fs); { chmod(".", 01777); mkdir("p", 01777), chmod("p", 01777); mk("p/r", "root"), mk("p/m", "mine"), chown("p/m", 1000, 1000), mk("p/n", "too"), chown("p/n", 1000, 1000); fflush(stdout); if (!fork()) { setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000); go("p/m", "p/r", EXCHANGE); go("p/r", "p/m", EXCHANGE); go("p/m", "p/n", EXCHANGE); go("p/m", "d/f", EXCHANGE); fflush(stdout); _exit(0); } wait(0); mkdir("p/d", 0755), mkdir("p/o", 0755), chown("p/o", 1000, 1000); fflush(stdout); if (!fork()) { setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000); go("p/m", "p/o", EXCHANGE); mkdir("p/o/z", 0755); mkdir("p/q", 0755), mkdir("p/q/z", 0555); go("p/m", "p/q", EXCHANGE); go("p/q/z", "p/q", EXCHANGE); mkdir("p/v", 0755); go("p/m/z", "p/v", EXCHANGE); go("p/v", "p/m/z", EXCHANGE); fflush(stdout); _exit(0); } wait(0); }
    printf("case: mounts on %s\n", fs); { mkdir("m", 0755); mount("t", "m", "tmpfs", 0, 0); mk("m/i", "in"); go("m", "e", EXCHANGE); go("e", "m", EXCHANGE); go("a", "m/i", EXCHANGE); go("a", "m", 0); umount("m"); }
    printf("case: races on %s\n", fs); { int n = strcmp(fs, "tmpfs") ? 400 : 8000; /* each a write to the disk */ race(0, n), race(1, n); }
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); umask(022); mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0); mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0); mkdir("/tmp/w", 0755), chdir("/tmp/w"); all("tmpfs");
    mkdir("/dev", 0755), mknod("/dev/vda", S_IFBLK | 0600, 0xfe00); mkdir("/d", 0755);
    if (mount("/dev/vda", "/d", "ext4", 0, 0)) printf("mount %m\n"); else { mkdir("/d/w", 0755), chdir("/d/w"); all("ext4"); chdir("/"); if (umount("/d")) printf("umount %m\n"); }
    puts("TEST PASS renexch"); return 0;
}
