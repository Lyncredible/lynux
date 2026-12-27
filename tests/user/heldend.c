// An ended process kept for its tracer: the tracer or the parent ends first; a signal by the number of a traced thread; shared I/O contexts.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static volatile int *sh;
static sigset_t chld;
static siginfo_t si;
static int sig(int ms) { struct timespec t = {ms / 1000, ms % 1000 * 1000000}; memset(&si, 0, sizeof si); return E(sigtimedwait(&chld, &si, &t)); }
static void *thread(void *a) { sh[1] = gettid(); for (;;) pause(); }
static char stack[65536];
static int sharer(void *a) { sh[1] = gettid(); for (;;) pause(); }
static void reset(void) { for (int i = 0; i < 20; i++) sh[i] = 0; }
static void await(int i) { while (!sh[i]) usleep(500); }
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    int st, k, tr, r;
    sh = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    sigemptyset(&chld), sigaddset(&chld, SIGCHLD), sigprocmask(SIG_BLOCK, &chld, 0);
    puts("case: the tracer ends without a wait");
    for (int i = 0; i < 3; i++) {
        // It ends before the tracee, after it, or by a signal.
        reset();
        if (!(k = fork())) { await(2); _exit(5); }
        if (!(tr = fork())) { ptrace(PTRACE_SEIZE, k, 0, 0), sh[3] = 1; if (i) sh[2] = 1, usleep(50000); if (i == 2) raise(SIGKILL); _exit(0); }
        await(3), usleep(20000), r = E(waitpid(k, &st, WNOHANG)), printf("  %d: before %d", i, r), waitpid(tr, &st, 0), sh[2] = 1, usleep(50000);
        r = waitpid(k, &st, WNOHANG), printf(", after: %s %x\n", r == k ? "it" : r ? "none" : "nothing yet", st);
        while (sig(20) > 0);
    }
    puts("case: the parent ends while the tracer keeps it");
    for (int i = 0; i < 2; i++) {
        reset(), prctl(PR_SET_CHILD_SUBREAPER, 1);
        int p = fork();
        if (!p) { if (!(k = fork())) { await(2); _exit(5); } sh[1] = k; await(4); _exit(0); }
        await(1), k = sh[1];
        if (!(tr = fork())) { ptrace(PTRACE_SEIZE, k, 0, 0), sh[2] = 1, usleep(30000), sh[4] = 1; await(5); if (i) r = waitpid(k, &st, __WALL), printf(", its wait %d %x", r == k, st); _exit(0); }
        waitpid(p, 0, 0), usleep(20000);
        while (sig(20) > 0);
        r = E(waitpid(k, &st, WNOHANG)), printf("  %d: the new parent's wait %d", i, r), sh[5] = 1;
        int n = 0;
        while (sig(200) > 0) n += si.si_pid == k;
        waitpid(tr, 0, 0), r = waitpid(k, &st, WNOHANG), printf(", told %d, then %d %x\n", n > 0, r == k, st);
    }
    puts("case: SIGTERM by the number of a traced thread");
    for (int i = 0; i < 4; i++) {
        // The first or the other is traced; the signal names the first or the other.
        reset();
        if (!(k = fork())) { pthread_t t; pthread_create(&t, 0, thread, 0); for (;;) pause(); }
        await(1), usleep(20000);
        int seized = i & 1 ? sh[1] : k, named = i & 2 ? sh[1] : k;
        ptrace(PTRACE_SEIZE, seized, 0, 0), kill(named, SIGTERM), usleep(50000);
        memset(&si, 0, sizeof si), st = 0, r = waitpid(seized, &st, __WALL | WNOHANG);
        printf("  traced %s, named %s: %s %x", i & 1 ? "other" : "first", i & 2 ? "other" : "first", r == seized ? "it" : r ? "none" : "nothing", r > 0 ? st : 0);
        if (r > 0 && WIFSTOPPED(st)) printf(", held back %d", E(ptrace(PTRACE_CONT, seized, 0, 0))), usleep(30000), printf(", alive %d", E(waitpid(k, &st, WNOHANG)) == 0);
        puts(""), kill(k, SIGKILL), waitpid(seized, &st, __WALL), waitpid(k, &st, 0);
        while (sig(20) > 0);
    }
    puts("case: clocks and I/O contexts");
    reset();
    pthread_t t;
    pthread_create(&t, 0, thread, 0), await(1);
    struct timespec ts;
    printf("  getres by the other's number: %d, as a thread's %d; by the first's %d\n", E(clock_getres(~(clockid_t)sh[1] << 3 | 2, &ts)), E(clock_getres(~(clockid_t)sh[1] << 3 | 6, &ts)), E(clock_getres(~(clockid_t)getpid() << 3 | 2, &ts)));
    for (int i = 0; i < 4; i++) {
        // Without and with a priority first; without and with CLONE_IO.
        reset();
        if (!(k = fork())) {
            if (i & 1) syscall(SYS_ioprio_set, 1, 0, 2 << 13 | 3);
            clone(sharer, stack + sizeof stack, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | (i & 2 ? CLONE_IO : 0), 0), await(1);
            int o = sh[1], a = E(syscall(SYS_kcmp, getpid(), o, 5, 0, 0)), b = syscall(SYS_ioprio_get, 1, o);
            printf("  %d: same %d, its priority %d", i, a == 0, b), syscall(SYS_ioprio_set, 1, o, 2 << 13 | 6);
            a = E(syscall(SYS_kcmp, getpid(), o, 5, 0, 0)), b = syscall(SYS_ioprio_get, 1, 0), printf("; set for it: same %d, mine %d\n", a == 0, b), _exit(0);
        }
        waitpid(k, 0, 0);
    }
    puts("TEST PASS heldend");
}
