// ptrace: TRACEME/SEIZE, syscall stops, registers, memory, signals, events.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <elf.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static long word = 0x1122334455667788;
static volatile sig_atomic_t usr1;
static void on_usr1(int s) { (void)s; usr1++; }

static int waitstop(pid_t p) {
    int st;
    CHECK(waitpid(p, &st, __WALL) == p);
    return st;
}

// Syscall stops, register access, return-value and syscall rewriting.
static void t_syscalls(void) {
    pid_t c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        pid_t a = syscall(SYS_getpid);   // tracer rewrites the result to 4242
        long b = syscall(SYS_getppid);   // tracer skips it (orig_rax = -1) and sets 77
        if (a != 4242) _exit(10);
        if (b != 77) _exit(11);
        if (word != 0x55aa) _exit(12);   // poked by the tracer
        _exit(0);
    }
    int st = waitstop(c);
    CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
    CHECK(ptrace(PTRACE_SETOPTIONS, c, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL) == 0);
    // PEEK/POKE (fork: same addresses).
    errno = 0;
    CHECK(ptrace(PTRACE_PEEKDATA, c, &word, 0) == 0x1122334455667788 && errno == 0);
    CHECK(ptrace(PTRACE_POKEDATA, c, &word, (void *)0x55aa) == 0);
    struct iovec loc = {&st, sizeof st}, rem = {&word, sizeof st};
    int tmp = st;
    loc.iov_base = &tmp;
    CHECK(process_vm_readv(c, &loc, 1, &rem, 1, 0) == sizeof tmp && tmp == 0x55aa);
    // A bad local buffer: EFAULT if nothing moved, else the bytes delivered.
    struct iovec bad[2] = {{&tmp, sizeof tmp}, {(void *)16, sizeof tmp}};
    struct iovec rem2 = {&word, 2 * sizeof tmp};
    CHECK(process_vm_readv(c, &bad[1], 1, &rem, 1, 0) == -1 && errno == EFAULT);
    CHECK(process_vm_readv(c, bad, 2, &rem2, 1, 0) == sizeof tmp);
    CHECK(process_vm_writev(c, &bad[1], 1, &rem, 1, 0) == -1 && errno == EFAULT);
    CHECK(process_vm_writev(c, bad, 2, &rem2, 1, 0) == sizeof tmp);
    CHECK(ptrace(PTRACE_POKEDATA, c, &word, (void *)0x55aa) == 0);
    int phase = 0, seen_getpid = 0, seen_getppid = 0;
    for (;;) {
        CHECK(ptrace(PTRACE_SYSCALL, c, 0, 0) == 0);
        st = waitstop(c);
        if (WIFEXITED(st)) {
            if (WEXITSTATUS(st) != 0) printf("child status %d\n", WEXITSTATUS(st));
            CHECK(WEXITSTATUS(st) == 0);
            break;
        }
        CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == (SIGTRAP | 0x80));
        struct user_regs_struct r;
        CHECK(ptrace(PTRACE_GETREGS, c, 0, &r) == 0);
        int entry = (long)r.rax == -ENOSYS;
        if (r.orig_rax == SYS_getpid && !entry && phase == 0) {
            CHECK((pid_t)r.rax == c);
            r.rax = 4242;
            CHECK(ptrace(PTRACE_SETREGS, c, 0, &r) == 0);
            seen_getpid = 1;
            phase = 1;
        } else if (r.orig_rax == SYS_getppid && entry) {
            r.orig_rax = -1;
            r.rax = 77;
            CHECK(ptrace(PTRACE_SETREGS, c, 0, &r) == 0);
            seen_getppid = 1;
        } else if (r.orig_rax == (unsigned long)-1 && !entry) {
            // Exit stop of the skipped call: result stays as set.
            CHECK(r.rax == 77);
        }
        // GETREGSET agrees with GETREGS.
        struct user_regs_struct r2;
        struct iovec iov = {&r2, sizeof r2};
        CHECK(ptrace(PTRACE_GETREGSET, c, NT_PRSTATUS, &iov) == 0 && iov.iov_len == sizeof r2);
        CHECK(r2.rip == r.rip && r2.orig_rax == r.orig_rax);
        errno = 0;
        long v = ptrace(PTRACE_PEEKUSER, c, offsetof(struct user_regs_struct, orig_rax), 0);
        CHECK(errno == 0 && v == (long)r.orig_rax);
    }
    CHECK(seen_getpid && seen_getppid);
}

// Signal-delivery-stops: suppress one signal, inject another.
static void t_signals(void) {
    pid_t c = fork();
    if (c == 0) {
        signal(SIGUSR1, on_usr1);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGUSR2);  // replaced by SIGUSR1 by the tracer
        raise(SIGTERM);  // suppressed
        _exit(usr1 == 1 ? 0 : 20);
    }
    int st = waitstop(c);
    CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGUSR2);
    siginfo_t si;
    CHECK(ptrace(PTRACE_GETSIGINFO, c, 0, &si) == 0 && si.si_signo == SIGUSR2);
    CHECK(ptrace(PTRACE_CONT, c, 0, SIGUSR1) == 0); // delivered directly, no new stop
    st = waitstop(c);
    CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGTERM);
    CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
    st = waitstop(c);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

// SEIZE, INTERRUPT, fork/exec/exit events, auto-attached child.
static void t_events(void) {
    int p[2];
    CHECK(pipe(p) == 0);
    pid_t c = fork();
    if (c == 0) {
        char b;
        read(p[0], &b, 1);
        pid_t g = fork();
        if (g == 0) {
            execl("/bin/true", "true", (char *)0);
            _exit(99);
        }
        int s;
        waitpid(g, &s, 0);
        _exit(WIFEXITED(s) ? WEXITSTATUS(s) : 98);
    }
    CHECK(ptrace(PTRACE_SEIZE, c, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT) == 0);
    CHECK(ptrace(PTRACE_INTERRUPT, c, 0, 0) == 0);
    int st = waitstop(c);
    CHECK(WIFSTOPPED(st) && (st >> 16) == PTRACE_EVENT_STOP);
    CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
    CHECK(write(p[1], "x", 1) == 1);
    pid_t g = 0;
    int got_fork = 0, got_exec = 0, got_gstart = 0, got_exit = 0, done = 0;
    while (!done) {
        pid_t w = waitpid(-1, &st, __WALL);
        CHECK(w > 0);
        if (WIFEXITED(st)) {
            if (w == c) {
                CHECK(WEXITSTATUS(st) == 0);
                done = 1;
            }
            continue;
        }
        CHECK(WIFSTOPPED(st));
        int ev = st >> 16;
        unsigned long msg = 0;
        if (ev == PTRACE_EVENT_FORK) {
            CHECK(w == c && ptrace(PTRACE_GETEVENTMSG, c, 0, &msg) == 0);
            CHECK(g == 0 || g == (pid_t)msg);
            g = msg;
            got_fork = 1;
        } else if (ev == PTRACE_EVENT_STOP && w != c) {
            // The auto-attached child starts stopped; it may be seen, and
            // go on, before its parent's fork event.
            CHECK(g == 0 || g == w);
            g = w;
            got_gstart = 1;
        } else if (ev == PTRACE_EVENT_EXEC) {
            CHECK(w == g);
            got_exec = 1;
        } else if (ev == PTRACE_EVENT_EXIT) {
            CHECK(ptrace(PTRACE_GETEVENTMSG, w, 0, &msg) == 0);
            got_exit += 1;
        }
        int sig = (ev == 0 && WSTOPSIG(st) != SIGTRAP) ? WSTOPSIG(st) : 0;
        CHECK(ptrace(PTRACE_CONT, w, 0, sig) == 0);
    }
    CHECK(got_fork && got_gstart && got_exec && got_exit == 2);
}

// SEIZE does not stop; SIGKILL works; detaching resumes.
static void t_detach(void) {
    pid_t c = fork();
    if (c == 0) {
        for (;;) pause();
    }
    CHECK(ptrace(PTRACE_SEIZE, c, 0, 0) == 0);
    CHECK(ptrace(PTRACE_SEIZE, c, 0, 0) == -1 && errno == EPERM);
    CHECK(ptrace(PTRACE_CONT, c, 0, 0) == -1 && errno == ESRCH); // not stopped
    CHECK(ptrace(PTRACE_INTERRUPT, c, 0, 0) == 0);
    int st = waitstop(c);
    CHECK(WIFSTOPPED(st));
    CHECK(ptrace(PTRACE_DETACH, c, 0, 0) == 0);
    CHECK(ptrace(PTRACE_PEEKDATA, c, &word, 0) == -1 && errno == ESRCH);
    kill(c, SIGKILL);
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    t_syscalls();
    t_signals();
    t_events();
    t_detach();
    printf("TEST PASS ptrace\n");
    return 0;
}
