// A stop signal stops every thread, SIGCONT resumes them all, and each
// takes the other's pending signals away.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile long *n;
static volatile int cont;
static void on(int s) { cont++; }
static void *spin(void *x) {
    for (;;) n[(long)x]++;
}
static void *naps(void *x) {
    for (;;) usleep(1000), n[(long)x]++;
}
static char state(int p, int t) {
    char b[600], f[60];
    sprintf(f, "/proc/%d/task/%d/stat", p, t);
    int fd = open(f, O_RDONLY), k = read(fd, b, 599);
    close(fd);
    if (k <= 0) return '-';
    b[k] = 0;
    return strrchr(b, ')')[2];
}
static void moving(const char *what) {
    long a[4];
    usleep(30000);
    for (int i = 0; i < 4; i++) a[i] = n[i];
    usleep(60000), printf("  %s:", what);
    for (int i = 0; i < 4; i++) printf(" %s", n[i] != a[i] ? "runs" : "still");
    puts("");
}
static int child(void) {
    int p = fork();
    if (p) return usleep(50000), p;
    pthread_t t;
    n[8] = gettid();
    pthread_create(&t, 0, naps, (void *)1);
    pthread_create(&t, 0, naps, (void *)2);
    pthread_create(&t, 0, spin, (void *)3);
    n[9] = 1;
    naps(0);
    return 0;
}
static void look(int p, int opt) {
    int st = 0, r = waitpid(p, &st, opt | WNOHANG);
    printf("    wait: %d %x\n", r == p, r == p ? st : 0);
}
static void sigs(const char *what) {
    sigset_t s;
    sigpending(&s), printf("  %s: CONT %d TSTP %d TTIN %d\n", what, sigismember(&s, SIGCONT), sigismember(&s, SIGTSTP), sigismember(&s, SIGTTIN));
}
static int init(void *x) {
    if (x) signal(SIGCONT, on);
    for (;;) usleep(1000), n[0]++;
}
int main() {
    static char stack[65536];
    setvbuf(stdout, 0, _IONBF, 0);
    n = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    puts("case: a process with four threads");
    int p = child(), st;
    moving("at first");
    kill(p, SIGSTOP), usleep(20000), look(p, WUNTRACED), look(p, WUNTRACED), moving("stopped");
    printf("  state %c\n", state(p, p));
    kill(p, SIGCONT), usleep(20000), look(p, WCONTINUED), look(p, WCONTINUED), moving("continued");
    syscall(SYS_tgkill, p, p, SIGSTOP), usleep(20000), look(p, WUNTRACED), moving("stopped by its first thread");
    kill(p, SIGSTOP), usleep(20000), look(p, WUNTRACED), moving("stopped again");
    kill(p, SIGCONT), kill(p, SIGSTOP), usleep(20000), look(p, WUNTRACED | WCONTINUED), moving("continued and stopped");
    kill(p, SIGCONT), usleep(20000), look(p, WUNTRACED | WCONTINUED), moving("continued");
    kill(p, SIGTSTP), usleep(20000), look(p, WUNTRACED), moving("SIGTSTP");
    kill(p, SIGTERM), usleep(20000), look(p, WUNTRACED), moving("SIGTERM");
    kill(p, SIGCONT), usleep(20000), look(p, WUNTRACED);
    p = child(), kill(p, SIGSTOP), usleep(20000), look(p, WUNTRACED), moving("stopped");
    kill(p, SIGKILL), usleep(20000), look(p, 0);
    puts("case: stopped and continued often");
    p = child();
    int bad = 0;
    for (int i = 0; i < 200; i++) {
        kill(p, SIGSTOP), waitpid(p, &st, WUNTRACED), bad += !WIFSTOPPED(st);
        usleep(200);
        long a = n[3];
        usleep(200), bad += a != n[3];
        kill(p, SIGCONT), waitpid(p, &st, WCONTINUED), bad += !WIFCONTINUED(st);
    }
    printf("  bad %d\n", bad), moving("then"), kill(p, SIGKILL), waitpid(p, &st, 0);
    puts("case: pending signals");
    sigset_t m, old;
    sigemptyset(&m), sigaddset(&m, SIGCONT), sigaddset(&m, SIGTSTP), sigaddset(&m, SIGTTIN), sigprocmask(SIG_BLOCK, &m, &old);
    int me = getpid();
    raise(SIGCONT), sigs("SIGCONT to the thread");
    raise(SIGTSTP), sigs("then SIGTSTP to it");
    kill(me, SIGTTIN), sigs("SIGTTIN to the process");
    kill(me, SIGCONT), sigs("SIGCONT to it");
    raise(SIGTSTP), sigs("SIGTSTP to the thread");
    raise(SIGCONT), sigs("SIGCONT to the thread");
    signal(SIGCONT, SIG_IGN), signal(SIGCONT, SIG_DFL), sigs("ignored for a while"), sigprocmask(SIG_SETMASK, &old, 0);
    puts("case: a namespace's init");
    for (long h = 0; h < 2; h++) {
        p = clone(init, stack + sizeof stack, CLONE_NEWPID | SIGCHLD, (void *)h), usleep(50000);
        kill(p, SIGSTOP), usleep(20000), look(p, WUNTRACED), moving("stopped");
        kill(p, SIGCONT), usleep(20000), look(p, WCONTINUED), moving(h ? "continued, with a handler" : "continued");
        kill(p, SIGTSTP), usleep(20000), look(p, WUNTRACED), moving("SIGTSTP");
        kill(p, SIGKILL), waitpid(p, &st, 0);
    }
    puts("TEST PASS stopall");
}
