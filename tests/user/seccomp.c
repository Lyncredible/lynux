// seccomp: strict mode, BPF filter actions (ERRNO, TRAP with SIGSYS
// siginfo, KILL_PROCESS, KILL_THREAD, TRACE, LOG, ALLOW), precedence over
// stacked filters, filter validation, privileges, inheritance over fork and
// exec, TSYNC, and /proc/<pid>/status.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); \
            fails++;                                                              \
        }                                                                         \
    } while (0)

#define NR offsetof(struct seccomp_data, nr)
#define ARCH offsetof(struct seccomp_data, arch)
#define ARG0 offsetof(struct seccomp_data, args[0])

static long sc(unsigned op, unsigned flags, void *a) { return syscall(SYS_seccomp, op, flags, a); }

// Filter: syscall `nr` gets `act`, everything else `other`.
static long install(unsigned flags, int nr, unsigned act, unsigned other) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARCH),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, act),
        BPF_STMT(BPF_RET | BPF_K, other),
    };
    struct sock_fprog p = {sizeof f / sizeof f[0], f};
    return sc(SECCOMP_SET_MODE_FILTER, flags, &p);
}

static const char *status_field(const char *name) {
    static char buf[4096];
    int fd = open("/proc/self/status", O_RDONLY);
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    char *s = strstr(buf, name);
    if (!s) return "";
    s += strlen(name);
    while (*s == '\t' || *s == ' ') s++;
    *strchr(s, '\n') = 0;
    return s;
}

static volatile siginfo_t got;
static volatile long ctx_rax;
static void on_sys(int sig, siginfo_t *si, void *uc) {
    (void)sig;
    got = *si;
    ctx_rax = ((ucontext_t *)uc)->uc_mcontext.gregs[REG_RAX];
}

// Run `f` in a child; its wait status.
static int child(void (*f)(void)) {
    pid_t p = fork();
    if (p == 0) {
        alarm(10);
        f();
        _exit(0);
    }
    int ws = -1;
    waitpid(p, &ws, 0);
    return ws;
}

static void nnp(void) { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); }

static void errno_action(void) {
    nnp();
    if (install(0, SYS_getppid, SECCOMP_RET_ERRNO | 42, SECCOMP_RET_ALLOW)) _exit(1);
    errno = 0;
    if (syscall(SYS_getppid) != -1 || errno != 42) _exit(2);
    if (getpid() <= 0) _exit(3);
    // Large data is capped at MAX_ERRNO.
    if (install(0, SYS_getuid, SECCOMP_RET_ERRNO | 0xffff, SECCOMP_RET_ALLOW)) _exit(4);
    errno = 0;
    if (syscall(SYS_getuid) != -1 || errno != 4095) _exit(5);
    // Status shows the mode and the stack.
    if (strcmp(status_field("Seccomp:"), "2") || strcmp(status_field("Seccomp_filters:"), "2")) _exit(6);
    if (prctl(PR_GET_SECCOMP) != 2) _exit(7);
    _exit(0);
}

static void trap_action(void) {
    nnp();
    struct sigaction sa = {.sa_sigaction = on_sys, .sa_flags = SA_SIGINFO};
    sigaction(SIGSYS, &sa, 0);
    if (install(0, SYS_getppid, SECCOMP_RET_TRAP | 7, SECCOMP_RET_ALLOW)) _exit(1);
    long r = syscall(SYS_getppid, 11, 22);
    if (got.si_signo != SIGSYS || got.si_code != 1 /* SYS_SECCOMP */) _exit(2);
    if (got.si_syscall != SYS_getppid || got.si_arch != AUDIT_ARCH_X86_64) _exit(3);
    if (got.si_errno != 7 || got.si_call_addr == 0) _exit(4);
    // Skipped: the return register still holds the syscall number.
    if (ctx_rax != SYS_getppid || r != SYS_getppid) _exit(5);
    _exit(0);
}

static void kill_process(void) {
    nnp();
    if (install(0, SYS_getppid, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_ALLOW)) _exit(1);
    syscall(SYS_getppid);
    _exit(2);
}

static void *thread_dies(void *a) {
    (void)a;
    syscall(SYS_getppid);
    return (void *)1;
}

static void kill_thread(void) {
    nnp();
    if (install(0, SYS_getppid, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_ALLOW)) _exit(1);
    pthread_t t;
    pthread_create(&t, 0, thread_dies, 0);
    // The other thread disappears; this one goes on (and is not killed).
    for (int i = 0; i < 100; i++) {
        usleep(10000);
        if (atoi(status_field("Threads:")) == 1) _exit(0);
    }
    _exit(3);
}

static void precedence(void) {
    nnp();
    // A later ALLOW cannot override an earlier ERRNO.
    if (install(0, SYS_getppid, SECCOMP_RET_ERRNO | 5, SECCOMP_RET_ALLOW)) _exit(1);
    if (install(0, SYS_getppid, SECCOMP_RET_ALLOW, SECCOMP_RET_ALLOW)) _exit(2);
    errno = 0;
    if (syscall(SYS_getppid) != -1 || errno != 5) _exit(3);
    if (install(0, SYS_getppid, SECCOMP_RET_ERRNO | 9, SECCOMP_RET_ALLOW)) _exit(4);
    errno = 0;
    // Equal actions: the newest filter's data.
    if (syscall(SYS_getppid) != -1 || errno != 9) _exit(5);
    _exit(0);
}

static void strict(void) {
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) != 0) _exit(1);
    write(1, "", 0);
    syscall(SYS_getpid);
    _exit(2); // exit_group is not allowed either
}

static void inherit(void) {
    nnp();
    if (install(0, SYS_getppid, SECCOMP_RET_ERRNO | 33, SECCOMP_RET_ALLOW)) _exit(1);
    pid_t p = fork();
    if (p == 0) {
        execl("/proc/self/exe", "seccomp", "probe", (char *)0);
        _exit(9);
    }
    int ws;
    waitpid(p, &ws, 0);
    _exit(WIFEXITED(ws) ? WEXITSTATUS(ws) : 8);
}

static volatile long sleeper_tid;
static void *sleeper(void *a) {
    (void)a;
    sleeper_tid = syscall(SYS_gettid);
    for (;;) pause();
    return 0;
}

static void tsync(void) {
    nnp();
    pthread_t t;
    pthread_create(&t, 0, sleeper, 0);
    usleep(10000);
    if (install(SECCOMP_FILTER_FLAG_TSYNC, SYS_getppid, SECCOMP_RET_ERRNO | 12, SECCOMP_RET_ALLOW))
        _exit(1);
    // The other thread has it too.
    char p[64];
    snprintf(p, sizeof p, "/proc/self/task/%ld/status", sleeper_tid);
    int n = 0;
    FILE *f = fopen(p, "r");
    char line[128];
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, "Seccomp_filters:", 16)) n = atoi(line + 16);
    if (f) fclose(f);
    if (n != 1) _exit(2);
    _exit(0);
}

static void privileges(void) {
    // Without no_new_privs or CAP_SYS_ADMIN: EACCES.
    if (setgid(1000) || setuid(1000)) _exit(1);
    errno = 0;
    if (install(0, SYS_getppid, SECCOMP_RET_ERRNO | 1, SECCOMP_RET_ALLOW) != -1 || errno != EACCES) _exit(2);
    nnp();
    if (install(0, SYS_getppid, SECCOMP_RET_ERRNO | 1, SECCOMP_RET_ALLOW) != 0) _exit(3);
    // Strict mode is not allowed on top of a filter.
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) != -1 || errno != EINVAL) _exit(4);
    _exit(0);
}

static void tracee(void) {
    nnp();
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    if (install(0, SYS_getppid, SECCOMP_RET_TRACE | 0x77, SECCOMP_RET_ALLOW)) _exit(1);
    // The tracer turns getppid into getpid.
    if (syscall(SYS_getppid) != getpid()) _exit(2);
    // Untraced RET_TRACE (tracer gone): ENOSYS, after the tracer detached.
    _exit(0);
}

static int trace_test(void) {
    pid_t p = fork();
    if (p == 0) {
        alarm(10);
        tracee();
    }
    int ws, ok = 0;
    waitpid(p, &ws, 0);
    ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACESECCOMP);
    ptrace(PTRACE_CONT, p, 0, 0);
    waitpid(p, &ws, 0);
    if (WIFSTOPPED(ws) && ws >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) {
        unsigned long msg = 0;
        ptrace(PTRACE_GETEVENTMSG, p, 0, &msg);
        long nr = ptrace(PTRACE_PEEKUSER, p, offsetof(struct user_regs_struct, orig_rax), 0);
        // struct ptrace_syscall_info: op, arch, ip, sp, then seccomp
        // {nr, args[6], ret_data}.
        unsigned long si[12] = {0};
        long n = ptrace(0x420e /* PTRACE_GET_SYSCALL_INFO */, p, sizeof si, si);
        ok = msg == 0x77 && nr == SYS_getppid && n >= 84 && (si[0] & 0xff) == 3 &&
             si[3] == SYS_getppid && (unsigned)si[10] == 0x77;
        ptrace(PTRACE_POKEUSER, p, offsetof(struct user_regs_struct, orig_rax), SYS_getpid);
        ptrace(PTRACE_CONT, p, 0, 0);
        waitpid(p, &ws, 0);
    }
    return ok && WIFEXITED(ws) && WEXITSTATUS(ws) == 0;
}

static void untraced(void) {
    nnp();
    if (install(0, SYS_getppid, SECCOMP_RET_TRACE, SECCOMP_RET_ALLOW)) _exit(1);
    errno = 0;
    if (syscall(SYS_getppid) != -1 || errno != ENOSYS) _exit(2);
    if (install(0, SYS_getppid, SECCOMP_RET_LOG, SECCOMP_RET_ALLOW)) _exit(3);
    _exit(0);
}

// Variable shifts use the low five bits of X, as Linux: syscall `nr` is
// allowed only if (a SHIFT x) == 0, which these never are.
static long shift_filter(int nr, unsigned a, unsigned code, unsigned x) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_IMM, a),
        BPF_STMT(BPF_LDX | BPF_IMM, x),
        BPF_STMT(BPF_ALU | code | BPF_X, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 77),
    };
    struct sock_fprog p = {sizeof f / sizeof f[0], f};
    return sc(SECCOMP_SET_MODE_FILTER, 0, &p);
}

static void shifts(void) {
    nnp();
    if (shift_filter(SYS_getppid, 1, BPF_LSH, 32)) _exit(1);
    if (shift_filter(SYS_getuid, 2, BPF_RSH, 33)) _exit(2);
    if (shift_filter(SYS_getgid, 1, BPF_LSH, 64)) _exit(3);
    errno = 0;
    if (syscall(SYS_getppid) != -1 || errno != 77) _exit(4);
    errno = 0;
    if (syscall(SYS_getuid) != -1 || errno != 77) _exit(5);
    errno = 0;
    if (syscall(SYS_getgid) != -1 || errno != 77) _exit(6);
    _exit(0);
}

// A scratch cell stored before it is loaded is fine.
static void scratch_ok(void) {
    nnp();
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_IMM, 5),
        BPF_STMT(BPF_ST, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_LDX | BPF_MEM, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {sizeof f / sizeof f[0], f};
    _exit(sc(SECCOMP_SET_MODE_FILTER, 0, &p) == 0 ? 0 : 1);
}

// Strict mode kills only the thread that broke it.
static void *strict_worker(void *a) {
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) == 0) syscall(SYS_getpid);
    return a;
}

static void strict_threads(void) {
    pthread_t t;
    pthread_create(&t, 0, strict_worker, 0);
    pthread_join(t, 0);
    _exit(42);
}

// After a seccomp stop the syscall is rechecked under the thread's current
// filters: here one a sibling TSYNC-installed while it was stopped.
static int go[2], done[2];
static void *installer(void *a) {
    char c;
    if (read(go[0], &c, 1) != 1) return a;
    long r = install(SECCOMP_FILTER_FLAG_TSYNC, SYS_getpid, SECCOMP_RET_ERRNO | 55,
                     SECCOMP_RET_ALLOW);
    write(done[1], r == 0 ? "y" : "n", 1);
    return a;
}

static int tsync_trace_test(void) {
    if (pipe(go) || pipe(done)) return 0;
    pid_t p = fork();
    if (p == 0) {
        alarm(10);
        nnp();
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        if (install(0, SYS_getppid, SECCOMP_RET_TRACE, SECCOMP_RET_ALLOW)) _exit(1);
        pthread_t t;
        pthread_create(&t, 0, installer, 0);
        errno = 0;
        long r = syscall(SYS_getppid); // becomes getpid, now denied
        _exit(r == -1 && errno == 55 ? 0 : 2);
    }
    int ws, ok = 0;
    waitpid(p, &ws, 0);
    ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACESECCOMP);
    ptrace(PTRACE_CONT, p, 0, 0);
    waitpid(p, &ws, 0);
    if (WIFSTOPPED(ws) && ws >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) {
        char c = 0;
        write(go[1], "g", 1);
        ok = read(done[0], &c, 1) == 1 && c == 'y';
        ptrace(PTRACE_POKEUSER, p, offsetof(struct user_regs_struct, orig_rax), SYS_getpid);
        ptrace(PTRACE_CONT, p, 0, 0);
        waitpid(p, &ws, 0);
    }
    return ok && WIFEXITED(ws) && WEXITSTATUS(ws) == 0;
}

// A maximal filter (32 KiB of instructions): `nr` gets `act`.
static long install_big(unsigned flags, int nr, unsigned act) {
    static struct sock_filter f[4096];
    int n = sizeof f / sizeof f[0];
    for (int i = 0; i < n - 4; i++)
        f[i] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR);
    f[n - 4] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1);
    f[n - 3] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, act);
    f[n - 2] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[n - 1] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog p = {n, f};
    return sc(SECCOMP_SET_MODE_FILTER, flags, &p);
}

static void big_kill_process(void) {
    nnp();
    if (install_big(0, SYS_getppid, SECCOMP_RET_KILL_PROCESS)) _exit(1);
    syscall(SYS_getppid);
    _exit(2);
}

static void big_kill_thread(void) {
    nnp();
    if (install_big(0, SYS_getppid, SECCOMP_RET_KILL_THREAD)) _exit(1);
    pthread_t t;
    pthread_create(&t, 0, thread_dies, 0);
    for (int i = 0; i < 200; i++) {
        usleep(5000);
        if (atoi(status_field("Threads:")) == 1) _exit(0);
    }
    _exit(3);
}

// The recheck after a TRACE stop kills: a TSYNC sibling installed a big
// KILL_PROCESS filter for getpid meanwhile.
static void *big_installer(void *a) {
    char c;
    if (read(go[0], &c, 1) != 1) return a;
    long r = install_big(SECCOMP_FILTER_FLAG_TSYNC, SYS_getpid, SECCOMP_RET_KILL_PROCESS);
    write(done[1], r == 0 ? "y" : "n", 1);
    return a;
}

static int traced_kill(void) {
    if (pipe(go) || pipe(done)) return 0;
    pid_t p = fork();
    if (p == 0) {
        alarm(10);
        nnp();
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        if (install(0, SYS_getppid, SECCOMP_RET_TRACE, SECCOMP_RET_ALLOW)) _exit(1);
        pthread_t t;
        pthread_create(&t, 0, big_installer, 0);
        syscall(SYS_getppid); // becomes getpid, now killed
        _exit(2);
    }
    int ws, ok = 0;
    waitpid(p, &ws, 0);
    ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACESECCOMP);
    ptrace(PTRACE_CONT, p, 0, 0);
    waitpid(p, &ws, 0);
    if (WIFSTOPPED(ws) && ws >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) {
        char c = 0;
        write(go[1], "g", 1);
        ok = read(done[0], &c, 1) == 1 && c == 'y';
        ptrace(PTRACE_POKEUSER, p, offsetof(struct user_regs_struct, orig_rax), SYS_getpid);
        ptrace(PTRACE_CONT, p, 0, 0);
        while (waitpid(p, &ws, 0) == p && WIFSTOPPED(ws))
            ptrace(PTRACE_CONT, p, 0, 0);
    }
    close(go[0]), close(go[1]), close(done[0]), close(done[1]);
    if (!(ok && WIFSIGNALED(ws) && WTERMSIG(ws) == SIGSYS))
        printf("traced_kill: ok=%d ws=%#x\n", ok, ws);
    return ok && WIFSIGNALED(ws) && WTERMSIG(ws) == SIGSYS;
}

static long mem_free_kb(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    long v = -1;
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "MemFree: %ld kB", &v) == 1) break;
    if (f) fclose(f);
    return v;
}

// Kills leave no filter behind: 3 x 100 kills of 32 KiB filters would
// keep ~10 MiB.
static int kills_reclaim(void) {
    struct rlimit no = {0, 0};
    setrlimit(RLIMIT_CORE, &no);
    for (int warm = 0; warm < 5; warm++) child(big_kill_process);
    long before = mem_free_kb();
    for (int i = 0; i < 100; i++) {
        int ws = child(big_kill_process);
        if (!WIFSIGNALED(ws) || WTERMSIG(ws) != SIGSYS) {
            printf("round %d: kill_process status %#x\n", i, ws);
            return 0;
        }
        ws = child(big_kill_thread);
        if (!WIFEXITED(ws) || WEXITSTATUS(ws) != 0) {
            printf("round %d: kill_thread status %#x\n", i, ws);
            return 0;
        }
        if (!traced_kill()) {
            printf("round %d: traced kill\n", i);
            return 0;
        }
    }
    long after = mem_free_kb();
    if (before - after > 3 * 1024) {
        printf("leaked %ld kB\n", before - after);
        return 0;
    }
    return 1;
}

#ifndef SECCOMP_FILTER_FLAG_TSYNC_ESRCH
#define SECCOMP_FILTER_FLAG_TSYNC_ESRCH (1UL << 4)
#endif

int main(int argc, char **argv) {
    if (argc > 1) {
        // probe: after exec, the filter still applies.
        errno = 0;
        long r = syscall(SYS_getppid);
        return r == -1 && errno == 33 && !strcmp(status_field("Seccomp:"), "2") ? 0 : 7;
    }
    setvbuf(stdout, 0, _IONBF, 0);
    CHECK(prctl(PR_GET_SECCOMP) == 0);
    CHECK(!strcmp(status_field("Seccomp:"), "0"));

    // Action availability and notifier sizes.
    unsigned a = SECCOMP_RET_TRAP;
    CHECK(sc(SECCOMP_GET_ACTION_AVAIL, 0, &a) == 0);
    a = SECCOMP_RET_LOG;
    CHECK(sc(SECCOMP_GET_ACTION_AVAIL, 0, &a) == 0);
    a = 0x12340000;
    CHECK(sc(SECCOMP_GET_ACTION_AVAIL, 0, &a) == -1 && errno == EOPNOTSUPP);
    CHECK(sc(99, 0, 0) == -1 && errno == EINVAL);

    // Malformed programs.
    struct sock_filter noret[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR)};
    struct sock_filter oob[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 64), BPF_STMT(BPF_RET | BPF_K, 0)};
    struct sock_filter jmp[] = {BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, 0), BPF_STMT(BPF_RET | BPF_K, 0)};
    struct sock_filter div0[] = {BPF_STMT(BPF_ALU | BPF_DIV | BPF_K, 0), BPF_STMT(BPF_RET | BPF_K, 0)};
    // Immediate shift >= 32; scratch loads not stored first (directly, or
    // on one branch only).
    struct sock_filter shk[] = {BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 32), BPF_STMT(BPF_RET | BPF_K, 0)};
    struct sock_filter uninit[] = {BPF_STMT(BPF_LD | BPF_MEM, 0),
                                   BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
    struct sock_filter partial[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
        BPF_STMT(BPF_ST, 0),
        BPF_STMT(BPF_LD | BPF_MEM, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog bad[] = {{1, noret}, {2, oob},    {2, jmp},     {2, div0},
                               {0, noret}, {2, shk},    {2, uninit},  {5, partial}};
    for (int i = 0; i < 8; i++) {
        errno = 0;
        CHECK(sc(SECCOMP_SET_MODE_FILTER, 0, &bad[i]) == -1 && errno == EINVAL);
    }
    CHECK(sc(SECCOMP_SET_MODE_FILTER, 0x400, &bad[0]) == -1 && errno == EINVAL);
    CHECK(prctl(PR_GET_SECCOMP) == 0);
    int ws = child(scratch_ok);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    ws = child(shifts);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    puts("validate ok");

    ws = child(errno_action);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    ws = child(trap_action);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    ws = child(kill_process);
    CHECK(WIFSIGNALED(ws) && WTERMSIG(ws) == SIGSYS);
    ws = child(kill_thread);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    ws = child(precedence);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    ws = child(untraced);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    CHECK(trace_test());
    CHECK(tsync_trace_test());
    CHECK(kills_reclaim());
    puts("actions ok");

    ws = child(strict);
    CHECK(WIFSIGNALED(ws) && WTERMSIG(ws) == SIGKILL);
    ws = child(strict_threads);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 42);
    ws = child(inherit);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    ws = child(tsync);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    ws = child(privileges);
    CHECK(WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    puts("modes ok");

    if (!fails) puts("TEST PASS seccomp");
    return fails != 0;
}
