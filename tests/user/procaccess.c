// What a user may still reach of another process through /proc/PID entries
// opened before it stopped being dumpable or changed its user.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static const char *err(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static const char *const l[] = {"fd/3", "fd/4", "exe", "cwd", "root", "ns/uts", "ns/user", "ns/pid_for_children", "map_files"};
static const char *const n[] = {"personality", "mountstats", "syscall", "io", "stack", "wchan", "auxv", "environ", "maps", "mounts", "timerslack_ns", "limits", "oom_score_adj", "clear_refs", "comm", "coredump_filter", "smaps", "smaps_rollup", "numa_maps", "pagemap"};
#define L (sizeof l / sizeof *l)
#define N (sizeof n / sizeof *n)
static int dir, fdd, nsd, tsk, lk[L], of[N], op[N];
static volatile int *go;
static char b[5000];
static void cl(int f) { if (f >= 0) close(f); }
static void hold(int k) {
    char p[80];
    sprintf(p, "/proc/%d", k), dir = open(p, O_RDONLY), fdd = openat(dir, "fd", O_RDONLY), nsd = openat(dir, "ns", O_RDONLY), sprintf(p, "task/%d", k), tsk = openat(dir, p, O_RDONLY);
    for (int i = 0; i < L; i++) lk[i] = E(openat(dir, l[i], O_PATH | O_NOFOLLOW));
    for (int i = 0; i < N; i++) of[i] = E(openat(dir, n[i], O_RDONLY)), op[i] = E(openat(dir, n[i], O_PATH));
}
static void tryall(int k) {
    char p[80]; int f; struct stat s;
    printf("  held fd/: open 3 %s, 4 %s,", err(f = E(openat(fdd, "3", O_RDONLY))), err(E(openat(fdd, "4", O_RDWR)))), cl(f);
    printf(" readlink %s, stat %s, lstat %s,", err(E(readlinkat(fdd, "3", b, 99))), err(E(fstatat(fdd, "3", &s, 0))), err(E(fstatat(fdd, "3", &s, AT_SYMLINK_NOFOLLOW))));
    int d = dup(fdd); lseek(d, 0, 0); printf(" list %s\n", err(E(getdents64(d, b, 4000)))), close(d);
    printf("  held ns/: open %s, readlink %s\n", err(f = E(openat(nsd, "uts", O_RDONLY))), err(E(readlinkat(nsd, "uts", b, 99)))), cl(f);
    printf("  links held:"); for (int i = 0; i < L; i++) { sprintf(p, "/proc/self/fd/%d", lk[i]); printf(" %s %s", l[i], lk[i] < 0 ? err(lk[i]) : err(E(readlinkat(lk[i], "", b, 99)))); } puts("");
    printf("  by the held directory:"); for (int i = 2; i < L - 1; i++) printf(" %s %s %s", l[i], err(f = E(openat(dir, l[i], O_RDONLY))), err(E(readlinkat(dir, l[i], b, 99)))), cl(f); puts("");
    printf("  by the thread's: cwd %s %s fd/3 %s\n", err(f = E(openat(tsk, "cwd", O_RDONLY))), err(E(readlinkat(tsk, "cwd", b, 99))), err(E(readlinkat(tsk, "fd/3", b, 99)))), cl(f);
    printf("  files, read:"); for (int i = 0; i < N; i++) printf(" %s %s", n[i], of[i] < 0 ? "-" : err(E(pread(of[i], b, 99, 0)))); puts("");
    printf("  files, by O_PATH:"); for (int i = 0; i < N; i++) { sprintf(p, "/proc/self/fd/%d", op[i]); f = E(open(p, O_RDONLY)); printf(" %s %s", n[i], err(f)); if (f >= 0) printf(",%s", err(E(read(f, b, 99)))), close(f); } puts("");
    printf("  afresh:"); for (int i = 0; i < L; i++) sprintf(p, "/proc/%d/%s", k, l[i]), printf(" %s %s %s", l[i], err(f = E(open(p, O_RDONLY))), err(E(readlink(p, b, 99)))), cl(f); puts("");
}
int main(int c, char **v) {
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), chmod("/tmp", 0777), mkdir("/tmp/s", 0700);
    if (fork()) { while (wait(0) > 0); return 0; }
    int f = open("/tmp/s/f", O_CREAT | O_RDWR, 0644); write(f, "x", 1), close(f);
    int m = memfd_create("go", 0); ftruncate(m, 4096), go = mmap(0, 4096, 3, MAP_SHARED, m, 0);
    chmod("/proc/self/exe", 0755);
    for (int w = 0; w < 6; w++) {
        static const char *const what[] = {"nothing changes", "it stops being dumpable", "it was root's all along", "it changes its user back", "the reader is root", "the reader's filesystem user is another"};
        printf("case: %s\n", what[w]), fflush(stdout), *go = 0;
        int u = fork(), st;
        if (!u) {
            int k;
            if (w == 2) k = fork(); // root's
            else { if (w == 3) { k = fork(); } else { if (w != 4) setgroups(0, 0), setgid(1000), setresuid(1000, 1000, w == 5 ? 2000 : 1000); prctl(PR_SET_DUMPABLE, 1), k = fork(); } }
            if (!k) {
                int e = open("/tmp/s/f", O_RDONLY); // refused for the user
                if (e < 0) e = open("/proc/self/exe", O_RDONLY);
                dup2(e, 13), dup2(memfd_create("m", 0), 4), dup2(13, 3);
                if (w == 3) setgroups(0, 0), setresgid(1000, 1000, 0), setresuid(1000, 1000, 0), prctl(PR_SET_DUMPABLE, 1);
                *go = 1; while (*go != 3) usleep(500);
                if (w == 1) prctl(PR_SET_DUMPABLE, 0);
                if (w == 3) setresuid(0, 0, 0), setresgid(0, 0, 0), prctl(PR_SET_DUMPABLE, 1);
                *go = 2; for (;;) pause();
            }
            if (w == 2 || w == 3) setgroups(0, 0), setgid(1000), setuid(1000), prctl(PR_SET_DUMPABLE, 1);
            while (*go != 1) usleep(500);
            go[1] = k, hold(k); if (w == 5) setfsuid(2000);
            *go = 3; while (*go != 2) usleep(500);
            tryall(k), fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0), kill(go[1], SIGKILL); if (st) printf("  ended with %x\n", st);
    }
    puts("case: itself, not dumpable"), fflush(stdout);
    int u = fork();
    if (!u) { setgid(1000), setuid(1000), prctl(PR_SET_DUMPABLE, 0); dup2(open("/proc/self/exe", O_RDONLY), 3), dup2(memfd_create("m", 0), 4), hold(getpid()), tryall(getpid()), fflush(stdout), _exit(0); }
    waitpid(u, 0, 0);
    puts("TEST PASS procaccess"), fflush(stdout);
}
