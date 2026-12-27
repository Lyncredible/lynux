// Entries of /proc/PID held open: a descriptor's link follows the descriptor,
// not the file, and tells nothing once the process is gone; maps are of the
// memory they were opened for; fdinfo needs access to the process.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static const char *err(int r) { return r > 0 ? "data" : !r ? "0" : strerrorname_np(-r); }
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static volatile int *go;
static char b[70000];
static void user(int u) { setgroups(0, 0), setresgid(u, u, u), setresuid(u, u, u), prctl(PR_SET_DUMPABLE, 1); }
static void turn(int n) { *go = n; for (int i = 0; *go == n && i < 20000; i++) usleep(500); }
static void until(int n) { for (int i = 0; *go != n && i < 20000; i++) usleep(500); }
static const char *lnk(int f) { static char r[100]; int n = E(readlinkat(f, "", r, 99)); if (n < 0) return strerrorname_np(-n); r[n] = 0; return r; }
static int at(int k, const char *n, int fl) { char p[80]; sprintf(p, "/proc/%d/%s", k, n); return E(open(p, fl)); }
int main(int c, char **v) {
    if (c > 1) { go = mmap(0, 4096, 3, MAP_SHARED, 9, 0); *go = 4; for (;;) pause(); }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), chmod("/tmp", 0777);
    if (fork()) { while (wait(0) > 0); return 0; }
    int m = memfd_create("go", 0); ftruncate(m, 4096), dup2(m, 9), go = mmap(0, 4096, 3, MAP_SHARED, m, 0);
    close(open("/tmp/a", O_CREAT | O_RDWR, 0666)), close(open("/tmp/b", O_CREAT | O_RDWR, 0666)), chmod("/tmp/a", 0666), chmod("/tmp/b", 0666);
    int st, k, u;
    for (int w = 0; w < 2; w++) {
        printf("case: a held link, the process %s\n", w ? "stops being dumpable" : "stays"), fflush(stdout), *go = 0;
        if (!(u = fork())) {
            user(1000);
            if (!(k = fork())) {
                int x = open("/tmp/a", O_RDWR); if (x != 3) dup2(x, 3), close(x);
                flock(3, LOCK_EX), turn(1);
                if (w) prctl(PR_SET_DUMPABLE, 0);
                turn(3); close(3); turn(5); if ((x = open("/tmp/b", O_RDWR)) != 3) dup2(x, 3), close(x);
                turn(7); for (;;) pause();
            }
            char p[60]; until(1);
            int d = at(k, "fd", O_RDONLY), l0 = E(openat(d, "3", O_PATH | O_NOFOLLOW)); *go = 2, until(3);
            int l = E(openat(d, "3", O_PATH | O_NOFOLLOW)), o = open("/tmp/a", O_RDWR); sprintf(p, "/proc/self/fd/%d", l);
            printf("  link %s", lnk(l)), printf(" %s, lock %s\n", lnk(l0), oks(E(flock(o, LOCK_EX | LOCK_NB))));
            *go = 4, until(5);
            printf("  closed: link %s, looked up %s, lock %s\n", lnk(l), oks(E(openat(d, "3", O_PATH | O_NOFOLLOW))), oks(E(flock(o, LOCK_EX | LOCK_NB))));
            struct stat s; printf("  its lstat %s\n", oks(E(fstat(l, &s)))); *go = 6, until(7);
            printf("  another file: link %s\n", lnk(l)), kill(k, SIGKILL); siginfo_t si; waitid(P_PID, k, &si, WEXITED | WNOWAIT);
            printf("  ended: link %s, first one %s\n", lnk(l), lnk(l0)), waitpid(k, 0, 0);
            printf("  gone: link %s, first one %s\n", lnk(l), lnk(l0)), fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("case: other links held, the process then gone"), fflush(stdout), *go = 0;
    if (!(u = fork())) {
        user(1000); if (!(k = fork())) for (;;) pause();
        static const char *const n[] = {"exe", "cwd", "root", "ns/uts", "ns/user", "ns/pid"}; int l[6]; usleep(20000);
        for (int i = 0; i < 6; i++) l[i] = at(k, n[i], O_PATH | O_NOFOLLOW);
        kill(k, SIGKILL), waitpid(k, 0, 0); printf(" "); for (int i = 0; i < 6; i++) printf(" %s %s", n[i], lnk(l[i]));
        puts(""), fflush(stdout), _exit(0);
    }
    waitpid(u, &st, 0);
    puts("case: maps held, the process then execs"), fflush(stdout), *go = 0;
    if (!(u = fork())) {
        user(1000); if (!(k = fork())) { turn(1); execl("/proc/self/exe", "x", "again", NULL); _exit(1); }
        until(1); static const char *const n[] = {"maps", "smaps", "numa_maps", "smaps_rollup", "pagemap", "environ", "auxv", "mem"}; int f[8], g[8];
        for (int i = 0; i < 8; i++) f[i] = at(k, n[i], O_RDONLY), g[i] = at(k, n[i], O_RDONLY);
        printf("  before:"); for (int i = 0; i < 4; i++) printf(" %s %s", n[i], err(E(pread(f[i], b, 60000, 0))));
        *go = 2, until(4), usleep(50000);
        printf("\n  after:"); for (int i = 0; i < 8; i++) printf(" %s %s %s", n[i], err(E(pread(f[i], b, 4096, i == 4 ? 4096 * 8 : i == 7 ? 0x400000 : 0))), err(E(read(g[i], b, 4000))));
        kill(k, SIGKILL), waitpid(k, 0, 0);
        printf("\n  gone:"); for (int i = 0; i < 4; i++) printf(" %s %s", n[i], err(E(pread(f[i], b, 4096, 0))));
        puts(""), fflush(stdout), _exit(0);
    }
    waitpid(u, &st, 0);
    puts("case: fdinfo"), fflush(stdout);
    for (int w = 0; w < 4; w++) {
        *go = 0; if (!(u = fork())) {
            if (w < 2) user(1000);
            if (!(k = fork())) { if (w == 3) user(1000); dup2(open("/tmp/a", O_RDWR), 3), turn(1); if (w == 1) prctl(PR_SET_DUMPABLE, 0); turn(3); for (;;) pause(); }
            until(1); if (w > 1) user(w == 2 ? 1000 : 2000);
            int d = at(k, "fdinfo", O_RDONLY), f = E(openat(d, "3", O_RDONLY)), p = E(openat(d, "3", O_PATH)); *go = 2, until(3); struct stat s; char q[60]; sprintf(q, "/proc/self/fd/%d", p);
            printf("  %s: dir %s, list %s, file %s, held %s, O_PATH reopened %s,", w == 1 ? "stops being dumpable" : w == 2 ? "root's" : w == 3 ? "another user's" : "own", oks(d), oks(E(getdents64(d, b, 4000))), oks(E(openat(d, "3", O_RDONLY))), oks(E(pread(f, b, 999, 0))), oks(E(open(q, O_RDONLY))));
            printf(" stat %s, afresh dir %s, file %s, mode %o\n", oks(E(fstatat(d, "3", &s, 0))), oks(at(k, "fdinfo", O_RDONLY)), oks(at(k, "fdinfo/3", O_RDONLY)), (sprintf(q, "/proc/%d/fdinfo", k), stat(q, &s), s.st_mode)), fflush(stdout), go[1] = k, _exit(0);
        }
        waitpid(u, &st, 0), kill(go[1], SIGKILL);
    }
    puts("case: a held fdinfo file"), fflush(stdout), *go = 0;
    if (!(u = fork())) {
        if (!(k = fork())) { dup2(open("/tmp/a", O_RDWR), 3), dup2(3, 4), turn(1), close(3), turn(3); for (;;) pause(); }
        until(1); int f = at(k, "fdinfo/3", O_RDONLY), g = at(k, "fdinfo/3", O_RDONLY), h = at(k, "fdinfo/4", O_RDONLY), n = at(k, "fdinfo/4", O_RDONLY); struct stat s;
        printf("  open %s", err(E(read(f, b, 5)))), *go = 2, until(3);
        printf(", closed: the rest %s", err(E(read(f, b, 999)))), printf(", afresh %s", err(E(pread(f, b, 999, 0)))), printf(", at 5 then %s", err(E(pread(f, b, 999, 5))));
        printf(", first read %s, stat %s\n", err(E(read(g, b, 999))), oks(E(fstat(g, &s))));
        siginfo_t si; read(h, b, 5), kill(k, SIGKILL), waitid(P_PID, k, &si, WEXITED | WNOWAIT);
        printf("  ended: the rest %s", err(E(read(h, b, 999)))), printf(", afresh %s", err(E(pread(h, b, 999, 0)))), waitpid(k, 0, 0);
        printf(", gone: afresh %s", err(E(pread(h, b, 999, 0)))), printf(", first read %s, stat %s\n", err(E(read(n, b, 999))), oks(E(fstat(n, &s)))), fflush(stdout), _exit(0);
    }
    waitpid(u, &st, 0);
    puts("case: access(2) goes by the real user"), fflush(stdout);
    k = fork(); if (!k) for (;;) pause();
    if (!(u = fork())) {
        char p[60]; setresuid(1000, 0, 0);
        static const char *const n[] = {"cwd/tmp", "cwd", "exe", "fd/9", "fdinfo/9", "maps", "status", "ns/uts"};
        printf(" "); for (int i = 0; i < 8; i++) sprintf(p, "/proc/%d/%s", k, n[i]), printf(" %s %s %s", n[i], oks(E(access(p, F_OK))), oks(E(faccessat(AT_FDCWD, p, F_OK, AT_EACCESS))));
        puts(""), fflush(stdout), _exit(0);
    }
    waitpid(u, &st, 0), kill(k, SIGKILL);
    puts("TEST PASS procheld"), fflush(stdout);
}
