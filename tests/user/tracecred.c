// What a traced process gains by an exec, and its tracer may read, goes by
// what the tracer could do when the tracing began, not by what it can now.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ errno = 0; long r_ = (r); errno ? -errno : r_ < 0 ? -1 : 0; })
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char b[70000]; static volatile int *go; static const char *const suid = "/tmp/suid", *const plain = "/tmp/plain";
static void user(int u) { setgroups(0, 0), setresgid(u, u, u), setresuid(u, u, u), prctl(PR_SET_DUMPABLE, 1); }
static void until(int n) { for (int i = 0; *go < n && i < 20000; i++) usleep(500); }
static const char *peek(int k) { struct user_regs_struct r; if (ptrace(PTRACE_GETREGS, k, 0, &r)) return "no regs"; return oks(E(ptrace(PTRACE_PEEKDATA, k, r.rsp, 0))); }
// The tracer at the exec stop of `k`; `drop`: then a user again, with an exec.
static void stop(int k, int drop) {
    int st; *go = 1; waitpid(k, &st, __WALL); if (st >> 16 == PTRACE_EVENT_FORK) { long c; ptrace(PTRACE_GETEVENTMSG, k, 0, &c); ptrace(PTRACE_CONT, k, 0, 0); k = c, waitpid(k, &st, __WALL), ptrace(PTRACE_CONT, k, 0, 0), waitpid(k, &st, __WALL); }
    printf(" event %d, tracer %d peeks %s", st >> 16, geteuid(), peek(k)), fflush(stdout);
    if (drop) { setresuid(1000, 1000, 1000), printf(", as a user %s", peek(k)), fflush(stdout); sprintf(b, "%d", k), execl(plain, "x", "after", b, NULL); }
    printf(","), fflush(stdout), ptrace(PTRACE_CONT, k, 0, 0), waitpid(k, &st, __WALL); _exit(0);
}
int main(int c, char **v) {
    if (c > 1) {
        if (!strcmp(v[1], "show")) { struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0}; struct __user_cap_data_struct d[2]; syscall(SYS_capget, &h, d); printf(" gets uid %d %d, capabilities %d\n", getuid(), geteuid(), d[0].permitted != 0), fflush(stdout), _exit(0); }
        int k = atoi(v[2]), st; go = mmap(0, 4096, 3, MAP_SHARED, 9, 0);
        if (!strcmp(v[1], "helper")) stop(k, 1); if (!strcmp(v[1], "stay")) stop(k, 0);
        printf(", after an exec %s,", peek(k)), fflush(stdout), ptrace(PTRACE_CONT, k, 0, 0), waitpid(k, &st, __WALL), _exit(0);
    }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0), chmod("/tmp", 0777);
    if (fork()) { while (wait(0) > 0); return 0; }
    int m = memfd_create("go", 0); ftruncate(m, 4096), dup2(m, 9), go = mmap(0, 4096, 3, MAP_SHARED, m, 0);
    char self[200] = {0}; readlink("/proc/self/exe", self, 199); int n, st;
    for (int s = 0; s < 2; s++) { int in = open(self, O_RDONLY), out = open(s ? suid : plain, O_CREAT | O_WRONLY, 0755); while ((n = read(in, b, 65536)) > 0) write(out, b, n); close(in), close(out); }
    chmod(suid, 04755);
    static const char *const how[] = {"traceme", "attach", "seize", "seize,-its-child"}, *const who[] = {"user", "user,-root-later,-user-again", "user,-root-later", "root", "root,-user-later"};
    puts("case: a user's process execs a set-user-ID program"), fflush(stdout);
    for (int h = 0; h < 4; h++) for (int w = 0; w < 5; w++) {
        *go = 0; int u = fork(); if (!u) {
            if (w < 3) user(1000);
            int k = fork(); if (!k) {
                user(1000); if (!h) ptrace(PTRACE_TRACEME, 0, 0, 0), raise(SIGSTOP); else *go = 5;
                if (h) while (*go == 5) usleep(500); until(1); if (h == 3) { int g = fork(); if (g) { waitpid(g, 0, 0); _exit(0); } }
                execl(suid, "x", "show", NULL), _exit(1);
            }
            long o = PTRACE_O_TRACEEXEC | (h == 3 ? PTRACE_O_TRACEFORK : 0); int r = 0;
            if (h) until(5); if (h == 1) r = E(ptrace(PTRACE_ATTACH, k, 0, 0)); if (h > 1) r = E(ptrace(PTRACE_SEIZE, k, 0, o));
            if (h < 2) waitpid(k, &st, 0), ptrace(PTRACE_SETOPTIONS, k, 0, o), ptrace(PTRACE_CONT, k, 0, 0); if (h) *go = 0;
            printf("  %s, %s: %s,", how[h], who[w], oks(r)), fflush(stdout); sprintf(b, "%d", k);
            if (w == 1 || w == 2) execl(suid, "x", w == 1 ? "helper" : "stay", b, NULL); if (w == 4) user(1000); stop(k, 0);
        }
        waitpid(u, &st, 0);
    }
    puts("case: PTRACE_TRACEME by who may do more than its parent"), fflush(stdout);
    for (int w = 0; w < 6; w++) {
        static const char *const n[] = {"both users", "a user of root", "root of a user", "both root", "another user", "root of a root without capabilities"};
        int u = fork(); if (!u) {
            int p[2]; pipe(p); int k = fork();
            if (!k) { read(p[0], b, 1); if (w < 2) user(1000); if (w == 4) user(2000); int r = E(ptrace(PTRACE_TRACEME, 0, 0, 0)); printf("  %s: %s", n[w], oks(r)); r = E(ptrace(PTRACE_TRACEME, 0, 0, 0)); printf(", again %s\n", oks(r)), fflush(stdout), _exit(0); }
            if (w == 0 || w == 2 || w == 4) user(1000);
            if (w == 5) { struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0}; struct __user_cap_data_struct d[2] = {0}; syscall(SYS_capset, &h, d); }
            write(p[1], b, 1), waitpid(k, &st, 0), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("TEST PASS tracecred"), fflush(stdout);
}
