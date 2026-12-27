// What a process may learn of another: /proc checks go by effective
// capabilities, system calls by permitted ones; addresses in stat; perf
// events of a program that execs a set-user-ID one.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/perf_event.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char b[70000]; static int word = 7;
static void user(int u) { setgroups(0, 0), setresgid(u, u, u), setresuid(u, u, u), prctl(PR_SET_DUMPABLE, 1); }
static void looks(const char *who, int k) {
    char p[60]; int x, z = 0; struct iovec l = {&x, 4}, m = {&word, 4};
    printf("  %s:", who); static const char *const n[] = {"mem", "maps", "exe", "fdinfo", "io", "syscall", "personality"};
    for (int i = 0; i < 7; i++) { sprintf(p, "/proc/%d/%s", k, n[i]); int f = E(open(p, i == 2 ? O_RDONLY : O_RDONLY)); printf(" %s %s", n[i], oks(f >= 0 && i > 3 ? E(read(f, b, 99)) : f)); }
    printf(", readv %s", oks(E(process_vm_readv(k, &l, 1, &m, 1, 0)))), printf(", kcmp %s", oks(E(syscall(SYS_kcmp, getpid(), k, 1, 0, 0))));
    long h, s; printf(", robust %s", oks(E(syscall(SYS_get_robust_list, k, &h, &s))));
    sprintf(p, "/proc/%d/stat", k); int f = open(p, O_RDONLY), r = read(f, b, 4000); b[r > 0 ? r : 0] = 0;
    char *q = strrchr(b, ')') + 2; unsigned long v[60] = {0}; int i = 3; for (q = strtok(q, " "); q; q = strtok(0, " ")) v[i++] = strtoul(q, 0, 10);
    printf("\n    stat: vsize %d rss %d code %s %s stack %s sp %lu pc %lu wchan %lu data %s %s brk %s args %s %s env %s %s\n", v[23] > 0, v[24] > 0,
#define W(n) (v[n] > 1 ? "set" : v[n] ? "1" : "0")
           W(26), W(27), W(28), v[29], v[30], v[35], W(45), W(46), W(47), W(48), W(49), W(50), W(51)), fflush(stdout);
}
static void caps(unsigned eff, unsigned prm) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0}; struct __user_cap_data_struct d[2] = {{eff, prm, 0}, {eff ? 0x1ff : 0, prm ? 0x1ff : 0, 0}};
    if (syscall(SYS_capset, &h, d)) perror("capset");
}
int main(int c, char **v) {
    if (c > 1) { for (volatile int i = 0; i < 30000000; i++); _exit(geteuid()); }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), chmod("/tmp", 0777);
    if (fork()) { while (wait(0) > 0); return 0; }
    int st, u, k; puts("case: looking"), fflush(stdout);
    for (int w = 0; w < 6; w++) {
        if (!(k = fork())) { if (w == 1) caps(0, 0); if (w == 4) user(1000); if (w == 5) user(1000), prctl(PR_SET_DUMPABLE, 0); for (;;) pause(); }
        usleep(20000);
        if (!(u = fork())) {
            static const char *const n[] = {"no effective, at one with", "no effective, at one without", "no permitted, at one with", "user at root's", "user at its own", "user at its undumpable"};
            if (w < 2) caps(0, ~0u); if (w == 2) caps(0, 0); if (w > 2) user(1000);
            looks(n[w], k), _exit(0);
        }
        waitpid(u, &st, 0), kill(k, SIGKILL), waitpid(k, 0, 0);
    }
    char self[200] = {0}; readlink("/proc/self/exe", self, 199); int n;
    for (int s = 0; s < 2; s++) { int in = open(self, O_RDONLY), out = open(s ? "/tmp/suid" : "/tmp/plain", O_CREAT | O_WRONLY, 0755); while ((n = read(in, b, 65536)) > 0) write(out, b, n); close(in), close(out); }
    chmod("/tmp/suid", 04755);
    int pp = open("/proc/sys/kernel/perf_event_paranoid", O_WRONLY); write(pp, "1", 1), close(pp);
    puts("case: perf events across an exec"), fflush(stdout);
    for (int w = 0; w < 4; w++) {
        if (!(u = fork())) {
            if (w < 3) user(1000);
            int go[2]; pipe(go);
            if (!(k = fork())) { read(go[0], b, 1); execl(w == 0 || w == 2 ? "/tmp/plain" : "/tmp/suid", "x", "y", NULL); _exit(99); }
            struct perf_event_attr a = {.type = PERF_TYPE_SOFTWARE, .size = sizeof a, .config = PERF_COUNT_SW_TASK_CLOCK, .exclude_kernel = 1, .enable_on_exec = w == 2, .disabled = w == 2};
            int f = E(syscall(SYS_perf_event_open, &a, k, -1, -1, 0)); long t = 0; write(go[1], b, 1), waitpid(k, &st, 0); int r = E(read(f, &t, 8));
            printf("  %s: open %s, read %s, counted %s, exit %d\n", w == 0 ? "plain" : w == 1 ? "set-user-ID" : w == 2 ? "plain, enabled by it" : "set-user-ID by root", oks(f), oks(r), t > 5000000 ? "the program" : "not the program", WEXITSTATUS(st)), fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("TEST PASS looks"), fflush(stdout);
}
