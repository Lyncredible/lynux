// A signal is judged as it is sent: one already taken doesn't end the process
// later, and one blocked, then handled, isn't dropped as ignored.
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static volatile int *turn, *ran, *dead;
static void h(int s) { (*ran)++; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static sigset_t m;
static void set(int how) { sigprocmask(how, &m, 0); }
static void act(int s, void (*f)(int), int fl) { struct sigaction a = {.sa_handler = f, .sa_flags = fl}; sigaction(s, &a, 0); }
// The receiver of each case; it waits for turn to be 1, and sets it to 0.
static void taker(int s) {
    struct timespec z = {0};
    act(s, SIG_DFL, 0), set(SIG_BLOCK);
    for (;;) { *turn = 1; while (sigtimedwait(&m, 0, &z) < 0); set(SIG_UNBLOCK), getppid(), set(SIG_BLOCK), (*ran)++; while (*turn); }
}
static void resets(int s) {
    set(SIG_BLOCK);
    for (;;) { act(s, h, SA_RESETHAND); int was = *ran; set(SIG_UNBLOCK), *turn = 1; while (*ran == was); set(SIG_BLOCK); while (*turn); }
}
static void handles(int s) {
    for (;;) { set(SIG_BLOCK), act(s, SIG_DFL, 0); int was = *ran; *turn = 1; act(s, h, 0), set(SIG_UNBLOCK); double e = now() + 1; while (*ran == was && now() < e); if (*ran == was) (*dead)++, (*ran)++; while (*turn); }
}
static void run(const char *w, void (*f)(int), int s, int how) {
    *turn = *ran = *dead = 0, sigemptyset(&m), sigaddset(&m, s), fflush(stdout);
    int k = syscall(SYS_clone, SIGCHLD | (how == 2 ? CLONE_NEWPID : 0), 0, 0, 0, 0), st, died = 0;
    if (!k) f(s), _exit(0);
    long n = 0;
    for (double e = now() + 2; now() < e && !died;) {
        while (!*turn && !(died = waitpid(k, &st, WNOHANG) == k));
        if (died) break;
        int was = *ran;
        how == 1 ? syscall(SYS_tgkill, k, k, s) : kill(k, s), n++;
        while (*ran == was && !(died = waitpid(k, &st, WNOHANG) == k));
        *turn = 0;
    }
    if (!died) kill(k, SIGKILL), waitpid(k, 0, 0);
    printf("  %s: %s, lost %d%s\n", w, died ? "died" : "lives", *dead, n > 1000 ? "" : ", few rounds"), fflush(stdout);
}
int main() {
    if (fork()) { while (wait(0) > 0); return 0; }
    turn = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0), ran = turn + 16, dead = turn + 32;
    puts("case: it takes the signal, then opens it");
    run("kill", taker, SIGTERM, 0), run("tgkill", taker, SIGTERM, 1);
    puts("case: SA_RESETHAND");
    run("kill", resets, SIGTERM, 0), run("tgkill", resets, SIGTERM, 1);
    puts("case: blocked, then handled and open");
    run("kill", handles, SIGCHLD, 0), run("tgkill", handles, SIGCHLD, 1);
    puts("case: a namespace's init");
    run("takes it", taker, SIGTERM, 2), run("blocked, then handled", handles, SIGTERM, 2);
    puts("TEST PASS sigloss"), fflush(stdout);
}
