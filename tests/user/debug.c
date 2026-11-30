// Debugger support: fault siginfo, single-step, int3, FP and debug registers,
// PTRACE_GET_SYSCALL_INFO, /proc/<pid>/{mem,auxv}, personality.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)
#ifndef NT_PRFPREG
#define NT_PRFPREG 2
#endif

static sigjmp_buf jb;
static siginfo_t got;
static greg_t trapno, cr2;

static void on_fault(int s, siginfo_t *si, void *uc) {
    (void)s;
    got = *si;
    trapno = ((ucontext_t *)uc)->uc_mcontext.gregs[REG_TRAPNO];
    cr2 = ((ucontext_t *)uc)->uc_mcontext.gregs[REG_CR2];
    siglongjmp(jb, 1);
}

extern char ud2_at[], int3_after[];

static void t_fault_info(void) {
    struct sigaction sa = {.sa_sigaction = on_fault, .sa_flags = SA_SIGINFO | SA_NODEFER};
    for (int s = 1; s < 32; s++)
        sigaction(s, &sa, 0);
    static volatile uintptr_t bad = 0x10;
    if (!sigsetjmp(jb, 1))
        *(int *volatile)(uintptr_t)bad = 1;
    CHECK(got.si_signo == SIGSEGV && got.si_code == SEGV_MAPERR && got.si_addr == (void *)0x10);
    CHECK(trapno == 14 && cr2 == 0x10);
    char *ro = mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!sigsetjmp(jb, 1))
        *(volatile char *)(ro + 8) = 1;
    CHECK(got.si_signo == SIGSEGV && got.si_code == SEGV_ACCERR && got.si_addr == ro + 8);
    // Executing a page without PROT_EXEC faults at the page.
    char *nx = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    nx[0] = (char)0xc3;
    if (!sigsetjmp(jb, 1))
        ((void (*)(void))nx)();
    CHECK(got.si_signo == SIGSEGV && got.si_code == SEGV_ACCERR && got.si_addr == nx);
    if (!sigsetjmp(jb, 1))
        asm volatile("int3\n.globl int3_after\nint3_after:");
    CHECK(got.si_signo == SIGTRAP && got.si_code == SI_KERNEL);
    if (!sigsetjmp(jb, 1))
        asm volatile(".globl ud2_at\nud2_at: ud2");
    CHECK(got.si_signo == SIGILL && got.si_code == ILL_ILLOPN && got.si_addr == ud2_at);
    if (!sigsetjmp(jb, 1))
        asm volatile("xor %%ecx, %%ecx; mov $1, %%eax; cltd; idiv %%ecx" ::: "eax", "ecx", "edx");
    CHECK(got.si_signo == SIGFPE && got.si_code == FPE_INTDIV);
    sa.sa_handler = SIG_DFL;
    sa.sa_flags = 0;
    for (int s = 1; s < 32; s++)
        sigaction(s, &sa, 0);
}

static pid_t start(void (*fn)(void)) {
    pid_t c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        fn();
        _exit(0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
    return c;
}

/// Wait for a SIGTRAP stop; returns its si_code (-1: another stop).
static int trap_code(pid_t c) {
    int st;
    siginfo_t si;
    CHECK(waitpid(c, &st, 0) == c);
    if (!WIFSTOPPED(st) || WSTOPSIG(st) != SIGTRAP)
        return -1;
    CHECK(ptrace(PTRACE_GETSIGINFO, c, 0, &si) == 0);
    return si.si_code;
}

static int trapped(pid_t c, int code) {
    int got = trap_code(c);
    if (got != code)
        printf("si_code %d, want %d\n", got, code);
    return got == code;
}

static void finish(pid_t c, int code) {
    int st;
    CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
    CHECK(waitpid(c, &st, 0) == c);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != code)
        printf("status %#x\n", st);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == code);
}

extern char step_start[], step_sys[], step_end[];

static void stepper(void) {
    asm volatile("step_start: nop; nop; mov $39, %%eax\n"
                 "step_sys: syscall; nop\nstep_end:" ::: "rax", "rcx", "r11", "memory");
}

static void t_step(void) {
    pid_t c = start(stepper);
    struct user_regs_struct r;
    int n = 0;
    do {
        CHECK(ptrace(PTRACE_SINGLESTEP, c, 0, 0) == 0);
        int code = trap_code(c);
        CHECK(code == TRAP_TRACE || code == TRAP_BRKPT); // the latter after syscalls
        CHECK(ptrace(PTRACE_GETREGS, c, 0, &r) == 0);
        CHECK(!(r.eflags & 0x100)); // TF hidden from the tracer
    } while (r.rip != (uintptr_t)step_start && ++n < 10000);
    CHECK(r.rip == (uintptr_t)step_start);
    uintptr_t want[] = {(uintptr_t)step_start + 1, (uintptr_t)step_start + 2, (uintptr_t)step_sys};
    for (int i = 0; i < 3; i++) {
        CHECK(ptrace(PTRACE_SINGLESTEP, c, 0, 0) == 0);
        CHECK(trapped(c, TRAP_TRACE));
        CHECK(ptrace(PTRACE_GETREGS, c, 0, &r) == 0 && r.rip == want[i]);
    }
    // Stepping over a syscall reports at its exit (TRAP_BRKPT on x86).
    CHECK(ptrace(PTRACE_SINGLESTEP, c, 0, 0) == 0);
    CHECK(trapped(c, TRAP_BRKPT));
    CHECK(ptrace(PTRACE_GETREGS, c, 0, &r) == 0);
    CHECK(r.rip == (uintptr_t)step_sys + 2 && (pid_t)r.rax == c);
    CHECK(ptrace(PTRACE_SINGLESTEP, c, 0, 0) == 0);
    CHECK(trapped(c, TRAP_TRACE));
    CHECK(ptrace(PTRACE_GETREGS, c, 0, &r) == 0 && r.rip == (uintptr_t)step_end);
    finish(c, 0);
}

static void breaker(void) {
    asm volatile("int3");
}

static void t_int3(void) {
    pid_t c = start(breaker);
    CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
    CHECK(trapped(c, SI_KERNEL));
    finish(c, 0);
}

static void fpu_user(void) {
    double d = 1.5;
    asm volatile("movsd %0, %%xmm7; int3; movsd %%xmm7, %0" : "+m"(d) :: "xmm7");
    _exit(d == 2.75 ? 0 : 3);
}

static void t_fpregs(void) {
    pid_t c = start(fpu_user);
    CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
    CHECK(trapped(c, SI_KERNEL));
    struct user_fpregs_struct f, f2;
    CHECK(ptrace(PTRACE_GETFPREGS, c, 0, &f) == 0);
    double d;
    memcpy(&d, &f.xmm_space[7 * 4], 8);
    CHECK(d == 1.5 && (f.mxcsr & 0xffc0) == 0x1f80 && f.cwd == 0x37f);
    struct iovec iov = {&f2, sizeof f2};
    CHECK(ptrace(PTRACE_GETREGSET, c, NT_PRFPREG, &iov) == 0 && iov.iov_len == sizeof f2);
    CHECK(memcmp(&f.xmm_space, &f2.xmm_space, sizeof f.xmm_space) == 0);
    d = 2.75;
    memcpy(&f.xmm_space[7 * 4], &d, 8);
    CHECK(ptrace(PTRACE_SETFPREGS, c, 0, &f) == 0);
    finish(c, 0);
}

static volatile long wvar;

static void writer(void) {
    wvar = 1;
    wvar = 2;
}

#define DR(n) (offsetof(struct user, u_debugreg) + (n) * 8)

static void t_watch(void) {
    pid_t c = start(writer);
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(4), 0) == -1 && errno == EIO);
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(0), &wvar) == 0);
    CHECK(ptrace(PTRACE_PEEKUSER, c, DR(0), 0) == (long)&wvar);
    // R/W 10 (I/O) is invalid.
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(7), 1 | 2 << 16) == -1 && errno == EINVAL);
    // L0, write, 8 bytes.
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(7), 1 | 1 << 16 | 2 << 18) == 0);
    CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
    CHECK(trapped(c, TRAP_HWBKPT));
    CHECK(ptrace(PTRACE_PEEKDATA, c, &wvar, 0) == 1);
    CHECK(ptrace(PTRACE_PEEKUSER, c, DR(6), 0) & 1);
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(6), 0) == 0);
    CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
    CHECK(trapped(c, TRAP_HWBKPT));
    CHECK(ptrace(PTRACE_PEEKDATA, c, &wvar, 0) == 2);
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(7), 0) == 0);
    finish(c, 0);
}

static __attribute__((noinline)) void target(void) { asm volatile(""); }

static void caller(void) {
    target();
    target();
}

static void t_hbreak(void) {
    pid_t c = start(caller);
    struct user_regs_struct r;
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(0), target) == 0);
    // Execute breakpoints must be one byte long.
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(7), 1 | 1 << 18) == -1 && errno == EINVAL);
    CHECK(ptrace(PTRACE_POKEUSER, c, DR(7), 1) == 0);
    for (int i = 0; i < 2; i++) {
        CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
        CHECK(trapped(c, TRAP_HWBKPT));
        CHECK(ptrace(PTRACE_GETREGS, c, 0, &r) == 0 && r.rip == (uintptr_t)target);
    }
    finish(c, 0);
}

static void sys_user(void) {
    getppid();
}

static void t_syscall_info(void) {
    pid_t c = start(sys_user);
    struct __ptrace_syscall_info si;
    CHECK(ptrace(PTRACE_GET_SYSCALL_INFO, c, sizeof si, &si) == offsetof(struct __ptrace_syscall_info, entry));
    CHECK(si.op == PTRACE_SYSCALL_INFO_NONE && si.arch == 0xc000003e);
    CHECK(ptrace(PTRACE_SETOPTIONS, c, 0, PTRACE_O_TRACESYSGOOD) == 0);
    for (;;) {
        int st;
        CHECK(ptrace(PTRACE_SYSCALL, c, 0, 0) == 0);
        CHECK(waitpid(c, &st, 0) == c && WIFSTOPPED(st) && WSTOPSIG(st) == (SIGTRAP | 0x80));
        long size = ptrace(PTRACE_GET_SYSCALL_INFO, c, sizeof si, &si);
        unsigned long msg;
        CHECK(ptrace(PTRACE_GETEVENTMSG, c, 0, &msg) == 0);
        CHECK(si.op == msg && size == (msg == 1 ? 80 : 33));
        if (si.op != PTRACE_SYSCALL_INFO_ENTRY || si.entry.nr != 110)
            continue; // raise()'s remaining syscalls
        struct user_regs_struct r;
        CHECK(ptrace(PTRACE_GETREGS, c, 0, &r) == 0);
        CHECK(si.instruction_pointer == r.rip && si.stack_pointer == r.rsp);
        CHECK(ptrace(PTRACE_SYSCALL, c, 0, 0) == 0);
        CHECK(waitpid(c, &st, 0) == c && WIFSTOPPED(st));
        size = ptrace(PTRACE_GET_SYSCALL_INFO, c, sizeof si, &si);
        CHECK(ptrace(PTRACE_GETEVENTMSG, c, 0, &msg) == 0);
        CHECK(si.op == PTRACE_SYSCALL_INFO_EXIT && msg == 2 && size == 33);
        CHECK(si.exit.rval == getpid() && !si.exit.is_error);
        // A short buffer gets the header only; the size stays the full one.
        memset(&si, 0xff, sizeof si);
        CHECK(ptrace(PTRACE_GET_SYSCALL_INFO, c, 1, &si) == 33 && si.op == 2 && si.arch == ~0u);
        break;
    }
    finish(c, 0);
}

static long text_word(void) { return 0x1234; }

static void t_proc_mem(void) {
    static long v = 42;
    char path[64];
    // Own memory, including a forced write to read-only text.
    int fd = open("/proc/self/mem", O_RDWR);
    CHECK(fd >= 0);
    long got_v = 0;
    CHECK(pread(fd, &got_v, 8, (uintptr_t)&v) == 8 && got_v == 42);
    char b;
    CHECK(pread(fd, &b, 1, (uintptr_t)text_word) == 1);
    CHECK(pwrite(fd, &b, 1, (uintptr_t)text_word) == 1);
    CHECK(pread(fd, &b, 1, 0x1000) == -1 && errno == EIO);
    close(fd);
    // A tracee's.
    pid_t c = start(sys_user);
    snprintf(path, sizeof path, "/proc/%d/mem", c);
    fd = open(path, O_RDWR);
    CHECK(fd >= 0);
    long nv = 77;
    CHECK(pwrite(fd, &nv, 8, (uintptr_t)&v) == 8);
    CHECK(ptrace(PTRACE_PEEKDATA, c, &v, 0) == 77 && v == 42);
    // Break into the tracee's text: copy-on-write leaves ours alone.
    unsigned char cc = 0xcc, orig = *(unsigned char *)text_word;
    CHECK(pwrite(fd, &cc, 1, (uintptr_t)text_word) == 1);
    CHECK((ptrace(PTRACE_PEEKTEXT, c, text_word, 0) & 0xff) == 0xcc);
    CHECK(*(unsigned char *)text_word == orig && text_word() == 0x1234);
    close(fd);
    finish(c, 0);
}

static void t_auxv(void) {
    unsigned long a[2 * 64];
    int fd = open("/proc/self/auxv", O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, a, sizeof a);
    close(fd);
    CHECK(n > 16 && n % 16 == 0);
    int seen = 0;
    for (ssize_t i = 0; i < n / 8; i += 2) {
        if (a[i] == AT_ENTRY)
            seen |= (a[i + 1] == getauxval(AT_ENTRY));
        if (a[i] == AT_PAGESZ)
            seen |= (a[i + 1] == 4096) << 1;
    }
    CHECK(seen == 3 && a[n / 8 - 2] == AT_NULL);
}

// Forced access ignores protection (PROT_NONE included) but keeps
// copy-on-write; process_vm_readv keeps the normal checks.
static void t_prot_none(void) {
    char *pg = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(pg != MAP_FAILED);
    pg[0] = 'A';
    CHECK(mprotect(pg, 8192, PROT_NONE) == 0);
    int fd = open("/proc/self/mem", O_RDWR);
    char b = 0;
    CHECK(pread(fd, &b, 1, (uintptr_t)pg) == 1 && b == 'A');
    CHECK(pwrite(fd, "B", 1, (uintptr_t)pg) == 1);
    CHECK(pread(fd, &b, 1, (uintptr_t)pg + 4096) == 1 && b == 0); // never touched
    struct iovec l = {&b, 1}, r = {pg, 1};
    CHECK(process_vm_readv(getpid(), &l, 1, &r, 1, 0) == -1 && errno == EFAULT);
    int ready[2], done[2];
    CHECK(pipe(ready) == 0 && pipe(done) == 0);
    pid_t c = fork();
    if (c == 0) {
        char x;
        if (write(ready[1], "r", 1) != 1 || read(done[0], &x, 1) != 1)
            _exit(1);
        if (mprotect(pg, 4096, PROT_READ) != 0)
            _exit(2);
        _exit(pg[0] == 'C' ? 0 : 3);
    }
    char x;
    CHECK(read(ready[0], &x, 1) == 1);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", c);
    int cf = open(path, O_RDWR);
    CHECK(cf >= 0 && pwrite(cf, "C", 1, (uintptr_t)pg) == 1);
    close(cf);
    CHECK(write(done[1], "d", 1) == 1);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(pread(fd, &b, 1, (uintptr_t)pg) == 1 && b == 'B'); // ours unchanged
    close(fd);
    CHECK(mprotect(pg, 8192, PROT_READ) == 0 && pg[0] == 'B');
    munmap(pg, 8192);
}

// auxv: 0400, owned like the process, ptrace read access needed to open.
static void t_auxv_perm(void) {
    struct stat s;
    CHECK(stat("/proc/self/auxv", &s) == 0 && (s.st_mode & 0777) == 0400 && s.st_uid == 0);
    int ready[2], done[2];
    CHECK(pipe(ready) == 0 && pipe(done) == 0);
    pid_t a = fork();
    if (a == 0) {
        char x;
        if (setgid(1000) || setuid(1000) || prctl(PR_SET_DUMPABLE, 0) != 0)
            _exit(1);
        if (write(ready[1], "r", 1) != 1 || read(done[0], &x, 1) != 1)
            _exit(2);
        _exit(0);
    }
    char x, path[64];
    CHECK(read(ready[0], &x, 1) == 1);
    snprintf(path, sizeof path, "/proc/%d/auxv", a);
    // Not dumpable: owned by root; root (CAP_SYS_PTRACE) may still read it.
    CHECK(stat(path, &s) == 0 && s.st_uid == 0);
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    close(fd);
    pid_t parent = getpid();
    pid_t b = fork();
    if (b == 0) {
        char p2[64];
        if (setgid(1000) || setuid(1000))
            _exit(1);
        if (open(path, O_RDONLY) != -1 || errno != EACCES)
            _exit(2); // same uid, but not dumpable
        snprintf(p2, sizeof p2, "/proc/%d/auxv", parent);
        if (open(p2, O_RDONLY) != -1 || errno != EACCES)
            _exit(3); // another uid
        // setuid cleared dumpable (the file became root's); our own is
        // readable once dumpable again.
        if (prctl(PR_SET_DUMPABLE, 1) != 0)
            _exit(5);
        int f = open("/proc/self/auxv", O_RDONLY);
        unsigned long v[2];
        if (f < 0 || read(f, v, sizeof v) != sizeof v)
            _exit(4);
        _exit(0);
    }
    int st;
    CHECK(waitpid(b, &st, 0) == b);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        printf("auxv child status %#x\n", st);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(write(done[1], "d", 1) == 1);
    CHECK(waitpid(a, &st, 0) == a && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static void t_personality(void) {
    CHECK(personality(0xffffffff) == 0);
    CHECK(personality(ADDR_NO_RANDOMIZE) == 0);
    CHECK(personality(0xffffffff) == ADDR_NO_RANDOMIZE);
    pid_t c = fork();
    if (c == 0)
        _exit(personality(0xffffffff) == ADDR_NO_RANDOMIZE ? 0 : 1);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(personality(0) == ADDR_NO_RANDOMIZE);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    t_fault_info();
    puts("fault info ok");
    t_step();
    t_int3();
    puts("step ok");
    t_fpregs();
    t_watch();
    t_hbreak();
    puts("registers ok");
    t_syscall_info();
    puts("syscall info ok");
    t_proc_mem();
    t_auxv();
    t_prot_none();
    t_auxv_perm();
    t_personality();
    puts("TEST PASS debug");
    return 0;
}
