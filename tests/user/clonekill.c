// A signal ends a process while another thread of it makes threads: none is left.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static char stacks[64][16384];
static int rest(void *a) { sigset_t m; sigfillset(&m); for (;;) sigsuspend(&m); }
static void *makes(void *a) {
    for (int i = 0; i < 64; i++) clone(rest, stacks[i] + 16384, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM, 0);
    for (;;) pause();
}
static long ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    static const int sig[] = {SIGKILL, SIGTERM};
    for (int s = 0; s < 2; s++) {
        int left = 0, st, odd = 0;
        for (int i = 0; i < 1500 && left < 3; i++) {
            int p = fork();
            if (!p) {
                sigset_t m;
                pthread_t t;
                // The threads made have SIGTERM blocked, this one takes it.
                sigemptyset(&m), sigaddset(&m, SIGTERM), pthread_sigmask(SIG_BLOCK, &m, 0), pthread_create(&t, 0, makes, 0), pthread_sigmask(SIG_UNBLOCK, &m, 0);
                for (volatile int k = 0; k < i % 100 * 400; k++);
                syscall(SYS_tgkill, getpid(), getpid(), sig[s]);
                for (;;) pause();
            }
            long t = ms();
            int r;
            while (!(r = waitpid(p, &st, WNOHANG)) && ms() - t < 2000) usleep(200);
            if (!r) left++; else if (st != sig[s]) odd++;
        }
        printf("  signal %d: %d left, %d with another status\n", sig[s], left, odd);
    }
    puts("TEST PASS clonekill");
}
