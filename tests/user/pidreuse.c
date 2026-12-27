// /proc/PID held open past the end of its process, its number then another's.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static const char *const names[] = {"status", "comm", "cmdline", "oom_score_adj", "clear_refs", "mem", "environ", "auxv", "pagemap", "uid_map", "mountinfo", "net/dev", "exe", "ns/uts", "ns/user", "cwd", "fd", "task"};
#define N (sizeof names / sizeof *names)
static const char *err(int r) { return r > 0 ? "data" : !r ? "0" : strerrorname_np(-r); }
int main() {
    char p[100], b[4096];
    int h[N], o[N];
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    int k = fork(), n = 0, again = 0;
    if (!k) for (;;) pause();
    for (int i = 0; i < N; i++) sprintf(p, "/proc/%d/%s", k, names[i]), h[i] = E(open(p, i == 4 || i == 1 || i == 3 ? O_RDWR : O_RDONLY)), o[i] = E(open(p, O_PATH | (i == 12 ? O_NOFOLLOW : 0)));
    sprintf(p, "/proc/%d", k);
    int d = open(p, O_RDONLY | O_DIRECTORY);
    sprintf(p, "/proc/%d/task/%d/children", k, k);
    int ch = E(open(p, O_RDONLY));
    kill(k, SIGKILL), waitpid(k, 0, 0);
    for (; n < 50 && !again; n++) {
        int f = open("/proc/sys/kernel/ns_last_pid", O_WRONLY);
        sprintf(p, "%d", k - 1), write(f, p, strlen(p)), close(f);
        int c = fork();
        if (!c) { if (getpid() == k && !fork()) prctl(PR_SET_PDEATHSIG, SIGKILL); for (;;) pause(); }
        if (c == k) again = 1; else kill(c, SIGKILL), waitpid(c, 0, 0);
    }
    printf("case: the number is another's: %d\n", again);
    for (int i = 0; i < N; i++) {
        printf("  %s: read %s", names[i], i > 15 ? "-" : h[i] < 0 ? "none" : i == 5 || i == 8 ? E(pread(h[i], b, 8, 0)) == 0 ? "0" : "data" : err(E(read(h[i], b, 64))));
        if (i == 1 || i == 3 || i == 4) printf(", written %s", err(E(write(h[i], "1", 1))));
        sprintf(p, "/proc/self/fd/%d", o[i]);
        if (i == 12) printf(", readlink %s", err(E(readlinkat(o[i], "", b, 99))));
        else { int f = E(open(p, O_RDONLY)); printf(", opened again %s", err(f)); if (f >= 0 && i < 12) printf(", read %d", E(read(f, b, 64)) > 0); if (f >= 0) close(f); }
        puts("");
    }
    printf("  signal by the directory %d, stat in it %d\n", E(syscall(SYS_pidfd_send_signal, d, SIGKILL, 0, 0)), E(openat(d, "stat", O_RDONLY)));
    usleep(20000), sprintf(p, "/proc/%d/task/%d/children", k, k);
    int nw = open(p, O_RDONLY), r1 = E(read(ch, b, 64)), r2 = E(read(nw, b, 64));
    printf("  children by the old file %s, by a new one %s\n", err(r1), err(r2));
    printf("  the new one lives: %d\n", waitpid(k, 0, WNOHANG) == 0), kill(k, SIGKILL);
    puts("TEST PASS pidreuse"), fflush(stdout);
}
