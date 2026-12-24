// A PID namespace's init is not killed by a signal it has no handler for,
// even one that was queued while blocked; a fault still kills it. Expected
// output recorded on Linux 7.0.
#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void pend(const char *who, int sig) {
    sigset_t s, old, p;
    sigemptyset(&s);
    sigaddset(&s, sig);
    sigprocmask(SIG_BLOCK, &s, &old);
    pid_t c = fork();
    if (c == 0)
        _exit(kill(getppid(), sig) != 0);
    int st;
    waitpid(c, &st, 0);
    sigpending(&p);
    printf("%s signal %d: kill %d pending %d\n", who, sig, WEXITSTATUS(st),
           sigismember(&p, sig));
    sigprocmask(SIG_SETMASK, &old, NULL);
    sigpending(&p);
    printf("%s signal %d: survived, pending %d\n", who, sig, sigismember(&p, sig));
}

static void all(const char *who) {
    int sigs[] = {SIGHUP, SIGQUIT, SIGTERM, SIGTSTP, SIGUSR1, SIGRTMIN + 1};
    for (unsigned i = 0; i < sizeof sigs / sizeof *sigs; i++)
        pend(who, sigs[i]);
    printf("%s raise: %d\n", who, raise(SIGTERM));
    alarm(1);
    int r = sleep(2);
    printf("%s alarm: slept, left %d\n", who, r);
}

// Run fn as the init of a new PID namespace and report how it ended.
static void in_ns(const char *name, void (*fn)(void)) {
    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWPID))
            _exit(1);
        pid_t i = fork();
        if (i == 0) {
            fn();
            fflush(stdout);
            _exit(0);
        }
        int st;
        waitpid(i, &st, 0);
        printf("%s: exit %d signal %d\n", name, WEXITSTATUS(st),
               WIFSIGNALED(st) ? WTERMSIG(st) : 0);
        fflush(stdout);
        _exit(0);
    }
    waitpid(c, NULL, 0);
}

static void ns_all(void) { all("ns init"); }
static void ns_fault(void) { *(volatile int *)8 = 1; }
static void ns_abort(void) { abort(); }
// A bad syscall user dispatch selector forces SIGSYS, an unreadable one
// SIGSEGV.
static void ns_selector(void) {
    static volatile char sel;
    prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, 0, 0, &sel);
    sel = 2;
    for (int i = 0; i < 1000; i++)
        syscall(SYS_getpid);
    __builtin_trap();
}
static void ns_badsel(void) {
    char *sel = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, 0, 0, sel);
    munmap(sel, 4096);
    for (int i = 0; i < 1000; i++)
        syscall(SYS_getpid);
    __builtin_trap();
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    in_ns("ns signals", ns_all);
    in_ns("ns fault", ns_fault);
    in_ns("ns abort", ns_abort);
    in_ns("ns selector", ns_selector);
    in_ns("ns bad selector", ns_badsel);
    if (getpid() == 1)
        all("init");
    puts("TEST PASS initsig");
    return 0;
}
