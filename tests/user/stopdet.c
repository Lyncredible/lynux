// A debugger that comes to, listens to, and leaves a stopped process.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile long *n;
static void *naps(void *x) {
    n[8 + (long)x] = gettid();
    for (;;) usleep(1000), n[(long)x]++;
}
static void moving(const char *what) {
    long a = n[0], b = n[1];
    usleep(50000), printf("  %s: %s %s\n", what, n[0] != a ? "runs" : "still", n[1] != b ? "runs" : "still");
}
static int child(void) {
    int p = fork();
    if (p) return usleep(30000), p;
    pthread_t t;
    pthread_create(&t, 0, naps, (void *)1), naps(0);
    return 0;
}
static int e(long r) { return r < 0 ? -errno : (int)r; }
static void told(const char *what, int opt) {
    int st[2] = {-1, -1}, s, r;
    for (int k = 0; k < 40; k++) {
        while ((r = waitpid(-1, &s, __WALL | WNOHANG | opt)) > 0) st[r != n[8]] = s;
        usleep(1000);
    }
    printf("  %s: %x %x\n", what, st[0], st[1]);
}
static int all(int req, long arg) {
    int a = e(ptrace(req, (int)n[8], 0, arg)), b = e(ptrace(req, (int)n[9], 0, arg));
    return a ? a : b;
}
static void in(int (*f)(int), int p) {
    // By a tracer that isn't the parent.
    if (!fork()) _exit(f(p));
    int st;
    while (waitpid(-1, &st, 0) == p);
}
// To its first thread: any could take one to the process.
static void one(int p, int sig) { syscall(SYS_tgkill, p, p, sig); }
static int seize;
static int come_and_go(int p) {
    printf("  attach: %d\n", all(seize ? PTRACE_SEIZE : PTRACE_ATTACH, 0));
    if (!seize) told("attached", 0), printf("  cont: %d\n", all(PTRACE_CONT, 0));
    one(p, SIGSTOP), told("SIGSTOP", 0), ptrace(PTRACE_CONT, (int)n[8], 0, SIGSTOP), told("passed on", 0), moving("in the group stop");
    printf("  detach: %d\n", all(PTRACE_DETACH, 0)), moving("detached");
    return 0;
}
static int come_late(int p) {
    printf("  attach: %d\n", all(seize ? PTRACE_SEIZE : PTRACE_ATTACH, 0)), told("attached", 0), moving("then");
    printf("  cont: %d\n", all(PTRACE_CONT, 0)), told("continued", 0), moving("continued");
    printf("  cont: %d\n", all(PTRACE_CONT, 0)), told("continued", 0), moving("continued");
    return 0; // The end of a tracer lets go of them.
}
static int listen_(int p) {
    all(PTRACE_SEIZE, 0), one(p, SIGSTOP), told("SIGSTOP", 0), ptrace(PTRACE_CONT, (int)n[8], 0, SIGSTOP), told("passed on", 0);
    printf("  listen: %d\n", all(PTRACE_LISTEN, 0)), printf("  cont: %d\n", all(PTRACE_CONT, 0)), moving("listening");
    printf("  interrupt: %d\n", all(PTRACE_INTERRUPT, 0)), told("interrupted", 0), moving("then");
    printf("  detach: %d\n", all(PTRACE_DETACH, 0)), moving("detached");
    return 0;
}
static int let_run(int p) {
    // Continued out of its group stop, then left.
    all(PTRACE_SEIZE, 0), one(p, SIGSTOP), told("SIGSTOP", 0), ptrace(PTRACE_CONT, (int)n[8], 0, SIGSTOP), told("passed on", 0);
    printf("  cont: %d\n", all(PTRACE_CONT, 0)), moving("continued"), printf("  interrupt: %d\n", all(PTRACE_INTERRUPT, 0)), told("interrupted", 0);
    printf("  detach: %d\n", all(PTRACE_DETACH, 0)), moving("detached");
    return 0;
}
static void after(int p) {
    int st = 0, r;
    r = waitpid(p, &st, WUNTRACED | WNOHANG), printf("  its parent hears: %d %x\n", r == p, r == p ? st : 0);
    kill(p, SIGCONT), usleep(20000), moving("SIGCONT");
    st = 0, r = waitpid(p, &st, WCONTINUED | WNOHANG), printf("  its parent hears: %d %x\n", r == p, r == p ? st : 0);
    kill(p, SIGSTOP), usleep(20000), moving("SIGSTOP");
    st = 0, r = waitpid(p, &st, WUNTRACED | WNOHANG), printf("  its parent hears: %d %x\n", r == p, r == p ? st : 0);
    kill(p, SIGKILL), waitpid(p, &st, 0), printf("  killed: %x\n", st);
}
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    int m = fork(), ms, p, st;
    if (m) return waitpid(m, &ms, 0), 0;
    n = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (seize = 0; seize < 2; seize++) {
        printf("case: left in a group stop, %s\n", seize ? "seized" : "attached");
        p = child(), in(come_and_go, p), after(p);
        printf("case: already stopped, %s\n", seize ? "seized" : "attached");
        p = child(), kill(p, SIGSTOP), waitpid(p, &st, WUNTRACED), in(come_late, p), moving("without its tracer"), after(p);
    }
    puts("case: interrupted while listening");
    p = child(), in(listen_, p), after(p);
    puts("case: left while running in a stopped group");
    p = child(), in(let_run, p), after(p);
    puts("TEST PASS stopdet");
}
