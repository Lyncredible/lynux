// sigtimedwait's arguments.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static int w(unsigned long set, long s, long ns, int size) {
    struct timespec t = {s, ns};
    long r = syscall(SYS_rt_sigtimedwait, &set, 0, &t, size);
    return r < 0 ? -errno : r;
}
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    unsigned long usr = 1ul << (SIGUSR1 - 1);
    sigset_t m;
    sigemptyset(&m), sigaddset(&m, SIGUSR1), sigprocmask(SIG_BLOCK, &m, 0);
    puts("case: sigtimedwait");
    static const long t[][2] = {{0, 0}, {-1, 0}, {0, -1}, {0, 1000000000}, {0, 999999}, {-1, 1000000000}};
    for (int i = 0; i < 6; i++) printf("  %ld %ld: %d\n", t[i][0], t[i][1], w(usr, t[i][0], t[i][1], 8));
    raise(SIGUSR1);
    printf("  pending, bad time: %d\n", w(usr, 0, -1, 8));
    printf("  pending, longest time: %d\n", w(usr, 0x7fffffffffffffff, 999999999, 8));
    printf("  size 16: %d\n", w(usr, 0, 0, 16));
    alarm(1), signal(SIGALRM, SIG_DFL);
    int p = fork();
    if (!p) printf("  not taken: %d\n", w(~0ul, 20, 0, 8)), _exit(3);
    int st;
    alarm(0), usleep(200000), kill(p, SIGSTOP), waitpid(p, &st, WUNTRACED);
    printf("  SIGSTOP waited for: %s\n", WIFSTOPPED(st) ? "stopped" : "no");
    kill(p, SIGKILL), waitpid(p, &st, 0);
    printf("  SIGKILL waited for: %d\n", WTERMSIG(st));
    puts("TEST PASS sigwait");
}
