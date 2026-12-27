// A program that gains capabilities from its file, not another user: the user
// who started it may not look into it, nor count it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/perf_event.h>
#include <linux/securebits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char b[70000]; static int word = 7;
static void caps(unsigned long e, unsigned long p, unsigned long i) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0}; struct __user_cap_data_struct d[2] = {{e, p, i}, {e >> 32, p >> 32, i >> 32}};
    if (syscall(SYS_capset, &h, d)) perror("  capset");
}
static void fcap(const char *f, unsigned p, unsigned i, int eff) { unsigned v[5] = {0x02000000 | eff, p, i, 0, 0}; if (setxattr(f, "security.capability", v, 20, 0)) perror("  setxattr"); }
int main(int c, char **v) {
    if (c > 1) {
        struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0}; struct __user_cap_data_struct d[2]; syscall(SYS_capget, &h, d);
        int ds = -1; prctl(PR_GET_PDEATHSIG, &ds);
        printf("  %s: dumpable %d, permitted %x effective %x, secure %ld, death signal %d,", v[1], prctl(PR_GET_DUMPABLE), d[0].permitted, d[0].effective, getauxval(AT_SECURE), ds), fflush(stdout);
        write(5, b, 1), read(6, b, 1); for (volatile int i = 0; i < 30000000; i++); _exit(0);
    }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0), chmod("/tmp", 0777);
    if (fork()) { while (wait(0) > 0); return 0; }
    int pp = open("/proc/sys/kernel/perf_event_paranoid", O_WRONLY); write(pp, "1", 1), close(pp); pp = open("/proc/sys/fs/suid_dumpable", O_WRONLY); write(pp, "0", 1), close(pp);
    char self[200] = {0}; readlink("/proc/self/exe", self, 199); int n, st;
    static const char *const f[] = {"/tmp/plain", "/tmp/net", "/tmp/perm", "/tmp/inh", "/tmp/suid2"};
    for (int s = 0; s < 5; s++) { int in = open(self, O_RDONLY), out = open(f[s], O_CREAT | O_WRONLY, 0755); while ((n = read(in, b, 65536)) > 0) write(out, b, n); close(in), close(out); }
    fcap(f[1], 1 << 13, 0, 1), fcap(f[2], 1 << 13, 0, 0), fcap(f[3], 0, 1 << 13, 1); chown(f[4], 2000, 2000), chmod(f[4], 04755);
    static const struct { const char *n; int f, had, nnp, amb, root; } t[] = {
        {"plain", 0}, {"file-capability", 1}, {"permitted-only", 2}, {"inheritable,-not-had", 3}, {"inheritable,-had", 3, 2}, {"file-capability-it-had", 1, 1}, {"no-new-privileges", 1, 0, 1}, {"ambient", 0, 1, 0, 1}, {"another-user's", 4}, {"drops-what-it-had", 0, 1}, {"root-regains", 0, 0, 0, 0, 1}};
    puts("case: what an exec gains"), fflush(stdout);
    for (int w = 0; w < 11; w++) {
        int u = fork();
        if (!u) {
            prctl(PR_SET_KEEPCAPS, 1); if (!t[w].root) setgroups(0, 0), setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000), prctl(PR_SET_DUMPABLE, 1);
            unsigned long had = t[w].had == 1 ? 1 << 13 : 0, inh = t[w].had == 2 || t[w].amb ? 1 << 13 : 0; caps(had, had | inh, inh);
            int a[2], g[2], go[2]; pipe(a), pipe(g), pipe(go); int k = fork();
            if (!k) {
                dup2(a[1], 15), dup2(g[0], 16), read(go[0], b, 1), dup2(15, 5), dup2(16, 6); if (t[w].nnp) prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                if (t[w].amb) prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 13, 0, 0);
                prctl(PR_SET_PDEATHSIG, SIGUSR1);
                execl(f[t[w].f], "x", t[w].n, NULL); _exit(9);
            }
            caps(0, had, 0);
            struct perf_event_attr at = {.type = PERF_TYPE_SOFTWARE, .size = sizeof at, .config = PERF_COUNT_SW_TASK_CLOCK, .exclude_kernel = 1};
            int e = E(syscall(SYS_perf_event_open, &at, k, -1, -1, 0)), x; write(go[1], b, 1), close(a[1]), read(a[0], b, 1);
            char p[60]; sprintf(p, "/proc/%d/maps", k); struct stat s; struct iovec l = {&x, 4}, m = {&word, 4}; long cnt = 0;
            printf(" maps %s", oks(E(open(p, O_RDONLY)))), stat(p, &s), printf(" owner %d, readv %s, late event %s,", s.st_uid, oks(E(process_vm_readv(k, &l, 1, &m, 1, 0))), oks(E(syscall(SYS_perf_event_open, &at, k, -1, -1, 0))));
            write(g[1], b, 1), waitpid(k, &st, 0), read(e, &cnt, 8), printf(" event %s %s, exit %d\n", oks(e), cnt > 5000000 ? "counts it" : "left", WEXITSTATUS(st)), fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("TEST PASS capexec"), fflush(stdout);
}
