// clone3: what it checks, set_tid, CLONE_INTO_CGROUP, CLONE_CLEAR_SIGHAND, pidfds.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
struct args { unsigned long long flags, pidfd, ctid, ptid, sig, stack, ssize, tls, tids, ntids, cg, more; };
static void hand(int s) {}
static int run(struct args *a, unsigned long n) {
    int p = E(syscall(SYS_clone3, a, n)), st = 0;
    if (!p) {
        struct sigaction u, i;
        sigaction(SIGUSR1, 0, &u), sigaction(SIGUSR2, 0, &i);
        _exit((u.sa_handler == SIG_DFL) + 2 * (i.sa_handler == SIG_IGN));
    }
    if (p > 0) waitpid(p, &st, __WALL), p = 1000 + (st >> 8);
    return p;
}
static void one(const char *w, struct args a) { printf("  %s: %d\n", w, run(&a, sizeof a - 8)); }
#define A(...) (struct args){.sig = SIGCHLD, __VA_ARGS__}
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    signal(SIGUSR1, hand), signal(SIGUSR2, SIG_IGN);
    puts("case: sizes");
    static const int n[] = {0, 8, 63, 64, 65, 72, 80, 88, 89, 96, 4096, 4097};
    char *big = mmap(0, 12288, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 12; i++) memset(big, 0, 8192), ((struct args *)big)->sig = SIGCHLD, printf("  %d: %d\n", n[i], run((void *)big, n[i]));
    big[88] = 1, printf("  96 with more: %d\n", run((void *)big, 96)), printf("  88 with more: %d\n", run((void *)big, 88));
    printf("  bad address: %d, %d\n", E(syscall(SYS_clone3, 8, 88)), E(syscall(SYS_clone3, 0, 88))), munmap(big + 4096, 4096), printf("  at the end: %d\n", E(syscall(SYS_clone3, big + 4096 - 80, 88)));
    puts("case: flags");
    for (int i = 0; i < 40; i++) {
        struct args a = A(.flags = 1ull << i);
        if (i == 8 || i == 17 || i == 14 || i == 7 || (i >= 25 && i <= 30)) continue;
        printf("  bit %d: %d\n", i, run(&a, 88));
    }
    one("newtime", A(.flags = 0x80)), one("detached", A(.flags = 0x400000)), one("clear, sighand", A(.flags = 0x100000000 | CLONE_SIGHAND | CLONE_VM));
    puts("case: stacks");
    char *s = mmap(0, 65536, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    one("no size", A(.stack = (long)s)), one("no stack", A(.ssize = 4096)), one("both", A(.stack = (long)s, .ssize = 65536)), one("kernel's", A(.stack = 1ull << 63, .ssize = 4096)), one("over the end", A(.stack = (1ull << 47) - 4096, .ssize = 65536));
    puts("case: set_tid");
    int t[40] = {30000, 30001}, st, p;
    one("one", A(.tids = (long)t, .ntids = 1)), one("again", A(.tids = (long)t, .ntids = 1)), one("two", A(.tids = (long)t, .ntids = 2)), one("no list", A(.ntids = 1)), one("no count", A(.tids = (long)t)), one("33", A(.tids = (long)t, .ntids = 33)), one("bad list", A(.tids = 8, .ntids = 1));
    t[0] = getpid(), one("in use", A(.tids = (long)t, .ntids = 1)), t[0] = 0, one("0", A(.tids = (long)t, .ntids = 1)), t[0] = -5, one("-5", A(.tids = (long)t, .ntids = 1)), t[0] = 1 << 30, one("too high", A(.tids = (long)t, .ntids = 1)), t[0] = 1, one("1", A(.tids = (long)t, .ntids = 1));
    t[0] = 30005;
    struct args a = A(.tids = (long)t, .ntids = 1);
    p = E(syscall(SYS_clone3, &a, 88));
    if (!p) _exit(getpid() == 30005);
    printf("  got it: %d", p), waitpid(p, &st, 0), printf(", itself %x\n", st), p = fork();
    if (!p) _exit(0);
    printf("  the next: %d\n", p == 30006), waitpid(p, 0, 0);
    t[0] = 1, t[1] = 30010, a = A(.flags = CLONE_NEWPID, .tids = (long)t, .ntids = 2), p = E(syscall(SYS_clone3, &a, 88));
    if (!p) _exit(getpid());
    printf("  a new namespace: %d", p), waitpid(p, &st, 0), printf(", itself %x\n", st);
    t[0] = 7, one("not its 1", A(.flags = CLONE_NEWPID, .tids = (long)t, .ntids = 1)), t[0] = 1, t[1] = 30011, one("three", A(.flags = CLONE_NEWPID, .tids = (long)t, .ntids = 3));
    if (!fork()) setuid(1000), t[0] = 30020, one("no privilege", A(.tids = (long)t, .ntids = 1)), _exit(0);
    wait(0);
    puts("case: pidfd");
    int fd = -1;
    one("nowhere", A(.flags = CLONE_PIDFD)), a = A(.flags = CLONE_PIDFD, .pidfd = (long)&fd), p = E(syscall(SYS_clone3, &a, 88));
    if (!p) _exit(0);
    struct pollfd pf = {fd, POLLIN};
    printf("  a pidfd %d, cloexec %d, ready %d", fd >= 0, fcntl(fd, F_GETFD), poll(&pf, 1, 1000)), waitpid(p, 0, 0), puts(""), close(fd);
    one("the same place", A(.flags = CLONE_PIDFD | CLONE_PARENT_SETTID, .pidfd = (long)&fd, .ptid = (long)&fd)), one("thread", A(.flags = CLONE_PIDFD | CLONE_THREAD | CLONE_VM | CLONE_SIGHAND, .pidfd = (long)&fd));
    struct rlimit none = {0, 1024}, old;
    getrlimit(RLIMIT_NOFILE, &old), none.rlim_max = old.rlim_max, setrlimit(RLIMIT_NOFILE, &none), one("no room", A(.flags = CLONE_PIDFD, .pidfd = (long)&fd)), setrlimit(RLIMIT_NOFILE, &old);
    printf("  a bad place: %d", E(syscall(SYS_clone3, &A(.flags = CLONE_PIDFD, .pidfd = 8), 88))), printf(", next fd %d\n", close(dup(0)));
    fd = -1, p = syscall(SYS_clone, CLONE_PIDFD | SIGCHLD, 0, &fd, 0, 0);
    if (!p) _exit(0);
    printf("  clone: %d, a pidfd %d\n", p > 0 ? 1 : -errno, fd >= 0), waitpid(p, 0, 0), close(fd);
    printf("  clone, with a tid: %d\n", E(syscall(SYS_clone, CLONE_PIDFD | CLONE_PARENT_SETTID | SIGCHLD, 0, &fd, 0, 0)));
    puts("case: clone, high flags");
    long hf[] = {1l << 32 | SIGCHLD, (int)(CLONE_IO | SIGCHLD), 1l << 33 | SIGCHLD, 1l << 40 | SIGCHLD};
    for (int i = 0; i < 4; i++) {
        p = syscall(SYS_clone, hf[i], 0, 0, 0, 0);
        if (!p) { struct sigaction u; sigaction(SIGUSR1, 0, &u), _exit(u.sa_handler == hand); }
        waitpid(p, &st, 0), printf("  %lx: %d, handler %d\n", hf[i], p > 0 ? 1 : -errno, st >> 8);
    }
    puts("case: cgroups");
    mkdir("/tmp", 0755), mkdir("/tmp/cg", 0755), printf("  mount %d\n", E(mount("x", "/tmp/cg", "cgroup2", 0, 0))), printf("  mkdir %d\n", E(mkdir("/tmp/cg/one", 0755)));
    int d = open("/tmp/cg/one", O_RDONLY), f = open("/tmp/cg/one/cgroup.procs", O_RDONLY), o = open("/", O_RDONLY), h = open("/tmp/cg/one", O_PATH);
    a = A(.flags = 0x200000000, .cg = d), p = E(syscall(SYS_clone3, &a, 88));
    if (!p) { char b[100]; int c = open("/proc/self/cgroup", O_RDONLY), k = read(c, b, 99); b[k] = 0, printf("  in %s", b), _exit(0); }
    waitpid(p, &st, 0), printf("  into one: %d\n", p > 0 ? 1 : p), one("a file", A(.flags = 0x200000000, .cg = f)), one("elsewhere", A(.flags = 0x200000000, .cg = o)), one("a path", A(.flags = 0x200000000, .cg = h)), one("none", A(.flags = 0x200000000, .cg = 99)), one("huge", A(.flags = 0x200000000, .cg = 1ull << 32)), one("without the flag", A(.cg = 99));
    // A thread: its function is only to exit (it runs on this stack's copy).
    int cgs[] = {d, open("/tmp/cg", O_RDONLY)};
    for (int i = 0; i < 2; i++) {
        a = (struct args){.flags = 0x200000000 | CLONE_THREAD | CLONE_VM | CLONE_SIGHAND, .cg = cgs[i], .stack = (long)s, .ssize = 65536};
        long rv = 435;
        __asm__ volatile("syscall\n test %%rax, %%rax\n jnz 1f\n mov $60, %%eax\n xor %%edi, %%edi\n syscall\n1:" : "+a"(rv) : "D"(&a), "S"(88l) : "rcx", "r11", "memory");
        printf("  a thread into %s: %ld\n", i ? "its own" : "another", rv > 0 ? 1 : rv), usleep(20000);
    }
    int k = open("/tmp/cg/cgroup.subtree_control", O_WRONLY);
    printf("  pids %d", E(write(k, "+pids", 5))), k = open("/tmp/cg/one/pids.max", O_WRONLY), printf(", max %d\n", E(write(k, "0", 1))), one("full", A(.flags = 0x200000000, .cg = d));
    if (!fork()) setuid(1000), one("no privilege", A(.flags = 0x200000000, .cg = d)), _exit(0);
    wait(0), printf("  rmdir %d\n", E(rmdir("/tmp/cg/one"))), one("removed", A(.flags = 0x200000000, .cg = d));
    puts("TEST PASS clone3x");
}
