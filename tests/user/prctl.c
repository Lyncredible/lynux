// prctl(2) options as Linux 7.0 on x86-64: return values and argument
// checks of every option, and the behaviour behind them: parent-death
// signals (process and thread parents), child subreapers, MDWE, PR_SET_TSC,
// speculation control (and /proc status), syscall user dispatch, timer id
// restore, PR_GET_AUXV, MCE kill policy, THP/KSM/IO-flusher flags.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static long P(long op, long a, long b, long c, long d) {
    errno = 0;
    long r = syscall(SYS_prctl, op, a, b, c, d);
    return r < 0 ? -errno : r;
}
#define T(op, a, b, c, d) printf("%-28s = %ld\n", #op "," #a "," #b "," #c "," #d, P(op, a, b, c, d))

static void status_spec(void) {
    char b[4096];
    FILE *f = fopen("/proc/self/status", "r");
    while (fgets(b, sizeof b, f))
        if (!strncmp(b, "Speculation", 11)) printf("  %s", b);
    fclose(f);
}

static volatile sig_atomic_t got;
static void on_usr1(int s) { got = s; }

static void *thread_parent(void *arg) {
    (void)arg;
    pid_t c = fork();
    if (!c) {
        prctl(PR_SET_PDEATHSIG, SIGUSR1);
        signal(SIGUSR1, on_usr1);
        for (int i = 0; i < 100 && !got; i++) usleep(10000);
        _exit(got == SIGUSR1 ? 42 : 1);
    }
    usleep(100000); // the thread exits; the process lives on
    return (void *)(long)c;
}

static volatile char selector;
static volatile int sys_code, sys_nr;
static void on_sigsys(int s, siginfo_t *si, void *uc) {
    (void)s;
    (void)uc;
    sys_code = si->si_code;
    sys_nr = si->si_syscall;
    selector = 0; // SYSCALL_DISPATCH_FILTER_ALLOW
}

static volatile int segv_code = -1;
static sigjmp_buf jb;
static void on_segv(int s, siginfo_t *si, void *uc) {
    (void)s;
    (void)uc;
    segv_code = si->si_code;
    siglongjmp(jb, 1);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int v = -1;
    long ta = 0;
    // Every option number with zero arguments (those that would change
    // state with zeros are left out).
    int skip[] = {4, 8, 15, 22, 24, 26, 28, 29, 31, 33, 35, 36, 38, 41, 53, 57, 59, 62, 65, 67, 75, 76, 77, 78, 0};
    printf("zero args:");
    for (int op = 0; op <= 85; op++) {
        int s = 0;
        for (int i = 0; skip[i]; i++) s |= skip[i] == op;
        if (!s) printf(" %d=%ld", op, P(op, 0, 0, 0, 0));
    }
    printf("\n");
    T(1, SIGUSR1, 0, 0, 0);
    T(2, (long)&v, 0, 0, 0);
    printf("pdeathsig %d\n", v);
    T(1, 65, 0, 0, 0);
    T(1, 0, 0, 0, 0);
    T(4, 2, 0, 0, 0);
    T(4, 0, 0, 0, 0);
    T(3, 0, 0, 0, 0);
    T(4, 1, 0, 0, 0);
    T(14, 1, 0, 0, 0);
    T(33, 1, 1, 0, 0);
    T(34, 0, 0, 0, 0);
    T(33, 1, 0, 0, 0);
    T(34, 0, 0, 0, 0);
    T(33, 1, 2, 0, 0);
    T(34, 0, 0, 0, 0);
    T(33, 2, 0, 0, 0);
    T(33, 1, 0, 1, 0);
    T(33, 0, 1, 0, 0);
    T(34, 1, 0, 0, 0);
    T(36, 1, 0, 0, 0);
    T(37, (long)&v, 0, 0, 0);
    printf("subreaper %d\n", v);
    T(36, 0, 0, 0, 0);
    T(38, 1, 1, 0, 0);
    T(39, 1, 0, 0, 0);
    int ctid;
    syscall(SYS_set_tid_address, &ctid);
    T(40, (long)&ta, 0, 0, 0);
    printf("tid_address ok %d\n", ta == (long)&ctid);
    T(41, 1, 0, 0, 0);
    T(42, 0, 0, 0, 0);
    T(41, 0, 0, 0, 0);
    T(42, 1, 0, 0, 0);
    T(41, 1, 1, 0, 0);
    T(47, 1, 0, 0, 0);
    T(47, 2, 1, 0, 0);
    T(47, 4, 0, 0, 0);
    T(47, 4, 1, 0, 0);
    T(47, 1, 99, 0, 0);
    T(47, 5, 0, 0, 0);
    T(57, 1, 0, 0, 0);
    T(58, 0, 0, 0, 0);
    T(57, 0, 0, 0, 0);
    T(57, 2, 0, 0, 0);
    T(62, 0, 0, 0, 0);
    T(67, 1, 0, 0, 0);
    T(68, 0, 0, 0, 0);
    char b[4096];
    FILE *f = fopen("/proc/self/ksm_stat", "r");
    while (fgets(b, sizeof b, f))
        if (strstr(b, "merge_any")) printf("  %s", b);
    fclose(f);
    T(67, 0, 0, 0, 0);
    T(68, 1, 0, 0, 0);
    T(78, 1, 3, 0, 0);
    T(78, 1, 16, 0, 0);
    T(78, 2, 0, 0, 0);
    T(78, 1, 0, 0, 0);
    T(78, 9, 0, 0, 0);
    char name[17] = {0};
    T(15, (long)"abcdefghijklmnopqrstu", 0, 0, 0);
    T(16, (long)name, 0, 0, 0);
    printf("name %s\n", name);
    T(15, 0, 0, 0, 0);

    // Speculation control.
    for (int w = 0; w <= 4; w++) printf("spec get %d = %ld\n", w, P(52, w, 0, 0, 0));
    T(52, 0, 1, 0, 0);
    T(53, 0, 1, 0, 0);
    T(53, 0, 4, 0, 0);
    T(53, 0, 4, 1, 0);
    T(52, 0, 0, 0, 0);
    T(53, 1, 4, 0, 0);
    T(52, 1, 0, 0, 0);
    status_spec();
    T(53, 0, 16, 0, 0);
    T(52, 0, 0, 0, 0);
    status_spec();
    T(53, 1, 16, 0, 0);
    T(53, 2, 2, 0, 0);
    T(53, 3, 2, 0, 0);
    if (!fork()) { // inherited; force is one-way; DISABLE_NOEXEC ends at exec
        printf("child spec %ld %ld\n", P(52, 0, 0, 0, 0), P(52, 1, 0, 0, 0));
        T(53, 0, 8, 0, 0);
        T(53, 0, 2, 0, 0);
        T(53, 0, 16, 0, 0);
        T(52, 0, 0, 0, 0);
        status_spec();
        _exit(0);
    }
    wait(NULL);
    T(53, 0, 2, 0, 0);
    T(53, 1, 2, 0, 0);

    // TSC: rdtsc raises SIGSEGV (SI_KERNEL) while PR_TSC_SIGSEGV.
    struct sigaction sa = {.sa_sigaction = on_segv, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, NULL);
    v = -1;
    T(25, (long)&v, 0, 0, 0);
    printf("tsc %d\n", v);
    T(26, 3, 0, 0, 0);
    T(26, 2, 0, 0, 0);
    P(25, (long)&v, 0, 0, 0);
    printf("tsc %d\n", v);
    if (!sigsetjmp(jb, 1)) {
        uint32_t lo, hi;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        printf("rdtsc ran\n");
    }
    printf("rdtsc segv code %#x\n", segv_code);
    if (!fork()) {
        segv_code = -1;
        if (!sigsetjmp(jb, 1)) {
            uint32_t lo, hi;
            __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        }
        printf("child rdtsc segv code %#x\n", segv_code);
        _exit(0);
    }
    wait(NULL);
    T(26, 1, 0, 0, 0);
    segv_code = -1;
    if (!sigsetjmp(jb, 1)) {
        uint32_t lo, hi;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    }
    printf("rdtsc after enable segv code %d\n", segv_code);

    // MDWE.
    T(65, 2, 0, 0, 0);
    T(65, 4, 0, 0, 0);
    if (!fork()) {
        T(65, 1, 0, 0, 0);
        T(66, 0, 0, 0, 0);
        T(65, 0, 0, 0, 0);
        T(65, 3, 0, 0, 0);
        char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        printf("mmap rwx: %d\n", mmap(0, 4096, 7, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED ? errno : 0);
        printf("mmap rx: %d\n", mmap(0, 4096, 5, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED ? errno : 0);
        printf("mprotect rw->rx: %d\n", mprotect(m, 4096, 5) ? errno : 0);
        printf("mprotect rw->r: %d\n", mprotect(m, 4096, 1) ? errno : 0);
        if (!fork()) {
            printf("grandchild mdwe %ld\n", P(66, 0, 0, 0, 0));
            _exit(0);
        }
        wait(NULL);
        _exit(0);
    }
    wait(NULL);
    if (!fork()) {
        T(65, 3, 0, 0, 0);
        T(66, 0, 0, 0, 0);
        if (!fork()) {
            printf("no-inherit grandchild mdwe %ld\n", P(66, 0, 0, 0, 0));
            _exit(0);
        }
        wait(NULL);
        _exit(0);
    }
    wait(NULL);

    // Syscall user dispatch: outside the allowed range, with the selector
    // on BLOCK, a syscall becomes SIGSYS (SYS_USER_DISPATCH) and returns
    // its own number.
    sa.sa_sigaction = on_sigsys;
    sigaction(SIGSYS, &sa, NULL);
    T(59, 0, 1, 0, 0);
    T(59, 2, 0, 0, 0);
    T(59, 3, 0, 0, 0);
    T(59, 1, -4096, 8192, 0);
    T(59, 1, 0, 0, (long)&selector);
    selector = 1;
    long r = syscall(SYS_getppid);
    printf("dispatched: ret %ld code %d nr %d selector %d\n", r, sys_code, sys_nr, selector);
    r = syscall(SYS_getppid);
    printf("allowed: ret == getppid %d\n", r == getppid());
    T(59, 0, 0, 0, 0);
    if (!fork()) {
        selector = 1;
        printf("child not dispatched: %d\n", syscall(SYS_getppid) == getppid());
        _exit(0);
    }
    wait(NULL);

    // Timer ids given by the caller.
    T(77, 2, 0, 0, 0);
    T(77, 3, 0, 0, 0);
    T(77, 1, 0, 0, 0);
    T(77, 2, 0, 0, 0);
    struct sigevent ev = {.sigev_notify = SIGEV_NONE};
    int id = 7;
    errno = 0;
    printf("timer_create id 7: %ld id %d\n", syscall(SYS_timer_create, CLOCK_MONOTONIC, &ev, &id) ? -errno : 0L, id);
    id = 7;
    printf("again: %ld\n", syscall(SYS_timer_create, CLOCK_MONOTONIC, &ev, &id) ? -errno : 0L);
    id = -5;
    printf("negative: %ld\n", syscall(SYS_timer_create, CLOCK_MONOTONIC, &ev, &id) ? -errno : 0L);
    T(77, 0, 0, 0, 0);
    errno = 0;
    printf("off: %ld id %d\n", syscall(SYS_timer_create, CLOCK_MONOTONIC, &ev, &id) ? -errno : 0L, id);

    // PR_GET_AUXV: the full size, with what fits copied.
    unsigned long aux[2] = {0, 0};
    long n = P(0x41555856, (long)aux, sizeof aux, 0, 0);
    printf("auxv size multiple of 16: %d, first type %lu\n", n > 0 && n % 16 == 0, aux[0]);
    unsigned long *all = malloc(n);
    P(0x41555856, (long)all, n, 0, 0);
    int ok = 0;
    for (int i = 0; i < n / 16; i++)
        if (all[2 * i] == AT_PAGESZ) ok = all[2 * i + 1] == 4096;
    printf("auxv AT_PAGESZ ok %d\n", ok);
    T(0x41555856, (long)aux, 16, 1, 0);

    // Parent-death signals and subreapers, below init.
    pid_t sec = fork();
    if (!sec) {
        // A child whose parent process exits.
        pid_t mid = fork();
        if (!mid) {
            pid_t g = fork();
            if (!g) {
                prctl(PR_SET_PDEATHSIG, SIGUSR1);
                signal(SIGUSR1, on_usr1);
                for (int i = 0; i < 100 && !got; i++) usleep(10000);
                _exit(got == SIGUSR1 ? 9 : 1);
            }
            usleep(100000);
            _exit(0);
        }
        // A child whose parent thread exits.
        pthread_t th;
        void *c;
        pthread_create(&th, NULL, thread_parent, NULL);
        pthread_join(th, &c);
        int st;
        waitpid((pid_t)(long)c, &st, 0);
        printf("thread-parent pdeathsig exit %d\n", WEXITSTATUS(st));
        waitpid(mid, &st, 0);
        // Subreaper: an orphaned grandchild is adopted here, not by init.
        prctl(PR_SET_CHILD_SUBREAPER, 1);
        int pfd[2];
        if (pipe(pfd)) return 1;
        pid_t sr = getpid();
        if (!fork()) {
            if (!fork()) {
                usleep(200000);
                char m = getppid() == sr;
                if (write(pfd[1], &m, 1) != 1) _exit(1);
                _exit(7);
            }
            _exit(0);
        }
        char m = 0;
        if (read(pfd[0], &m, 1) != 1) m = 0;
        printf("orphan adopted by subreaper %d\n", m);
        int reaped = 0, seven = 0;
        pid_t w;
        while ((w = wait(&st)) > 0) {
            reaped++;
            seven |= WIFEXITED(st) && WEXITSTATUS(st) == 7;
        }
        printf("reaped %d (orphan status 7: %d)\n", reaped, seven);
        _exit(0);
    }
    // (As PID 1, orphans come here too: wait for this child only.)
    waitpid(sec, NULL, 0);
    puts("TEST PASS prctl");
    return 0;
}
