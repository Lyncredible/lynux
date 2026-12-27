// Stops a tracer sees when several are asked for at once, or a second comes
// while a thread is listening.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int *sh; // tids, counters
static void count(int s) { sh[4]++; }
static void *work(void *x) { sh[1] = syscall(SYS_gettid); for (;;) sh[3]++; }
static int a, b, p;
static void see(const char *what) {
    int st, t, got = 0;
    usleep(30000), printf("  %s:", what);
    for (int i = 0; i < 60; i++) {
        t = waitpid(-1, &st, __WALL | WNOHANG | WUNTRACED | WCONTINUED);
        if (t <= 0) { usleep(1000); continue; }
        siginfo_t s = {0};
        printf(" %s %x", t == a ? "first" : t == b ? "second" : "other", st), got++;
        if (WIFSTOPPED(st) && !ptrace(PTRACE_GETSIGINFO, t, 0, &s)) printf(" code %x%s", s.si_code, s.si_pid == t ? " itself" : s.si_pid == getpid() ? " parent" : s.si_pid ? " pid" : "");
        i = 0;
    }
    printf(got ? "\n" : " nothing\n");
}
static int pt(int r, int t, long d) { return ptrace(r, t, 0, d) < 0 ? -errno : 0; }
static void sig(int t, int s) { syscall(SYS_tgkill, p, t, s); }
static void begin(const char *n) {
    printf("case: %s\n", n), memset((void *)sh, 0, 64);
    if (!(p = fork())) {
        pthread_t t;
        pthread_create(&t, 0, work, 0), sh[0] = syscall(SYS_gettid);
        signal(SIGUSR1, count);
        for (;;) {
            sh[2]++;
            if (sh[5]) { sh[5] = 0; if (!vfork()) _exit(0); }
        }
    }
    while (!sh[0] || !sh[1]) usleep(1000);
    a = p, b = sh[1];
}
static void seize(void) { printf("  seize %d %d\n", pt(PTRACE_SEIZE, a, 0), pt(PTRACE_SEIZE, b, 0)); }
static void runs(void) {
    int x = sh[2], y = sh[3];
    usleep(20000), printf("  runs: first %d second %d\n", x != sh[2], y != sh[3]);
}
static void end(void) { kill(p, SIGKILL); while (waitpid(-1, 0, __WALL) > 0); }
#define LISTEN 0x4208
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    sh = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    begin("stop, then interrupt, while in a stop"), seize();
    pt(PTRACE_INTERRUPT, a, 0), see("interrupted"), sig(a, SIGSTOP), pt(PTRACE_INTERRUPT, a, 0);
    pt(PTRACE_CONT, a, 0), see("continued"), pt(PTRACE_CONT, a, 0), see("again"), pt(PTRACE_CONT, a, SIGSTOP), see("again"), pt(PTRACE_CONT, a, 0), see("again"), runs(), end();
    begin("interrupt while the stop is delivered"), seize();
    sig(a, SIGSTOP), see("signal"), pt(PTRACE_INTERRUPT, a, 0), pt(PTRACE_CONT, a, SIGSTOP), see("delivered"), pt(PTRACE_CONT, a, 0), see("continued"), pt(PTRACE_CONT, b, 0), see("second continued"), runs(), end();
    begin("a second stop while one listens"), seize();
    sig(a, SIGSTOP), see("signal"), pt(PTRACE_CONT, a, SIGSTOP), see("delivered");
    printf("  listen %d, continue %d\n", pt(LISTEN, a, 0), pt(PTRACE_CONT, b, 0)), see("then"), runs();
    sig(b, SIGSTOP), see("signal"), printf("  deliver %d\n", pt(PTRACE_CONT, b, SIGSTOP)), see("delivered"), runs();
    printf("  continue %d %d\n", pt(PTRACE_CONT, a, 0), pt(PTRACE_CONT, b, 0)), see("then"), runs();
    kill(p, SIGCONT), see("SIGCONT"), end();
    begin("a second stop while both ran on"), seize();
    sig(a, SIGSTOP), see("signal"), pt(PTRACE_CONT, a, SIGSTOP), see("delivered");
    printf("  continue %d %d\n", pt(PTRACE_CONT, a, 0), pt(PTRACE_CONT, b, 0)), see("then"), runs();
    sig(b, SIGSTOP), see("signal"), pt(PTRACE_CONT, b, SIGSTOP), see("delivered"), runs(), end();
    begin("SIGCONT, then a stop, while one listens"), seize();
    sig(a, SIGSTOP), see("signal"), pt(PTRACE_CONT, a, SIGSTOP), see("delivered"), pt(LISTEN, a, 0), pt(LISTEN, b, 0), see("listening");
    kill(p, SIGCONT), see("SIGCONT"), pt(PTRACE_CONT, a, 0), see("first continued"), pt(PTRACE_CONT, a, 0), pt(PTRACE_CONT, b, 0), see("both continued"), runs(), end();
    begin("a signal given with a stop's end"), seize();
    pt(PTRACE_INTERRUPT, a, 0), see("interrupted"), printf("  options %d\n", pt(PTRACE_SETOPTIONS, a, 0x20)), pt(PTRACE_CONT, a, SIGUSR1), see("then"), printf("  heard %d\n", sh[4]);
    sh[5] = 1, see("vfork"), pt(PTRACE_CONT, a, SIGUSR1), see("then"), printf("  heard %d\n", sh[4]), pt(PTRACE_CONT, a, 0), see("then");
    sig(a, SIGSTOP), see("signal"), pt(PTRACE_CONT, a, SIGSTOP), see("delivered"), pt(PTRACE_CONT, a, SIGUSR1), see("then"), printf("  heard %d\n", sh[4]);
    sig(a, SIGUSR1), see("signal"), pt(PTRACE_CONT, a, SIGUSR1), see("then"), printf("  heard %d\n", sh[4]), end();
    puts("TEST PASS stopmore");
}
