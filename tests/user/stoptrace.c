// Stops of traced threads, while threads come and go, and of process groups
// that nobody could continue.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile long *n;
static volatile int chld;
static void on(int s) { chld++; }
static void *naps(void *x) {
    n[8 + (long)x] = gettid();
    for (;;) usleep(1000), n[(long)x]++;
}
static void *none(void *x) { return 0; }
static void moving(const char *what) {
    long a[3];
    usleep(30000);
    for (int i = 0; i < 3; i++) a[i] = n[i];
    int runs = 0;
    usleep(50000);
    for (int i = 0; i < 3; i++) runs += n[i] != a[i];
    printf("  %s: %d run\n", what, runs);
}
static int child(void) {
    int p = fork();
    if (p) return usleep(30000), p;
    pthread_t t;
    pthread_create(&t, 0, naps, (void *)1), pthread_create(&t, 0, naps, (void *)2);
    naps(0);
    return 0;
}
static void look(int p) {
    // Which of its threads tell of what, in the order of threads.
    int st[3] = {-1, -1, -1};
    for (int k = 0; k < 40; k++) {
        int s, r = waitpid(-1, &s, __WALL | WUNTRACED | WNOHANG);
        if (r <= 0) { usleep(1000); continue; }
        for (int i = 0; i < 3; i++) if (r == n[8 + i]) st[i] = s;
    }
    // Any of them may take the signal.
    for (int i = 0; i < 2; i++) for (int j = 0; j < 2; j++) if ((unsigned)st[j] > (unsigned)st[j + 1]) { int t = st[j]; st[j] = st[j + 1], st[j + 1] = t; }
    printf("    told: %x %x %x\n", st[0], st[1], st[2]);
}
static void all(int req, long arg) {
    for (int i = 0; i < 3; i++) ptrace(req, (int)n[8 + i], 0, arg);
}
// To its first thread: any could take one to the process.
static void one(int p, int sig) { syscall(SYS_tgkill, p, p, sig); }
static void group(const char *what, int sig, int mode) {
    // A leader (its parent in another session if mode is 0) and its child.
    int up[2], st;
    pipe(up);
    int p = fork();
    if (!p) {
        if (mode == 0) setsid();
        else setpgid(0, 0);
        int c = fork();
        if (!c) {
            if (mode == 2) setpgid(0, 0);
            signal(SIGHUP, SIG_DFL), n[20] = getpid(), n[0] = 0;
            for (;;) usleep(1000), n[0]++;
        }
        usleep(20000), kill(c, sig), usleep(20000);
        int r = waitpid(c, &st, WUNTRACED | WNOHANG);
        printf("  %s: %d %x\n", what, r == c, r == c ? st : 0);
        if (r != c) kill(c, SIGKILL), wait(0);
        else {
            // The stopped one's group is orphaned as this one ends.
            write(up[1], "s", 1);
        }
        _exit(0);
    }
    close(up[1]), waitpid(p, &st, 0), usleep(30000);
    char b;
    if (read(up[0], &b, 1) == 1) {
        char f[40], t[300] = "";
        sprintf(f, "/proc/%ld/stat", n[20]);
        int fd = open(f, O_RDONLY);
        read(fd, t, 299), close(fd);
        printf("    its parent ended: %c\n", *t ? strrchr(t, ')')[2] : '-');
        kill(n[20], SIGKILL);
    }
    close(up[0]);
}
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    int m = fork(), ms;
    if (m) return waitpid(m, &ms, 0), 0; // pid 1 can't continue a group
    signal(SIGCHLD, on);
    n = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (int seize = 0; seize < 2; seize++) {
        printf("case: traced, %s\n", seize ? "seized" : "attached");
        int p = child(), st;
        all(seize ? PTRACE_SEIZE : PTRACE_ATTACH, 0);
        if (!seize) look(p), all(PTRACE_CONT, 0);
        moving("at first"), one(p, SIGSTOP), usleep(20000), look(p), moving("SIGSTOP");
        ptrace(PTRACE_CONT, p, 0, SIGSTOP), look(p), moving("passed on");
        all(PTRACE_CONT, 0), look(p), moving("continued by ptrace");
        one(p, SIGCONT), look(p), all(PTRACE_CONT, 0), moving("SIGCONT");
        all(PTRACE_CONT, 0), look(p), all(PTRACE_CONT, 0), moving("and on");
        kill(p, SIGKILL), usleep(20000);
        while (waitpid(-1, &st, __WALL) > 0);
    }
    puts("case: seized, listening");
    int p = child(), st, bad = 0;
    all(PTRACE_SEIZE, 0), one(p, SIGSTOP), usleep(20000), look(p);
    ptrace(PTRACE_CONT, p, 0, SIGSTOP), look(p), all(PTRACE_LISTEN, 0), moving("listening"), look(p);
    one(p, SIGCONT), look(p), all(PTRACE_CONT, 0), look(p), all(PTRACE_CONT, 0), moving("SIGCONT");
    kill(p, SIGKILL), usleep(20000);
    while (waitpid(-1, &st, __WALL) > 0);
    puts("case: threads come and go");
    if (!(p = fork())) for (;;) {
        pthread_t t[4];
        for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, none, 0);
        for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
        n[0]++;
    }
    usleep(20000);
    for (int i = 0; i < 10000; i++) {
        kill(p, SIGSTOP), waitpid(p, &st, WUNTRACED), bad += !WIFSTOPPED(st);
        long a = n[0];
        usleep(100), bad += a != n[0];
        kill(p, SIGCONT), waitpid(p, &st, WCONTINUED), bad += !WIFCONTINUED(st);
        if (i % 3) usleep(i % 50);
    }
    printf("  bad %d\n", bad), kill(p, SIGKILL), waitpid(p, &st, 0);
    if (!(p = fork())) { pthread_t t; n[1] = 0; pthread_create(&t, 0, naps, (void *)1), pthread_detach(t), n[0] = 1, pthread_exit(0); }
    usleep(30000), kill(p, SIGSTOP), usleep(20000);
    st = 0, printf("  its first thread ended: %d %x", waitpid(p, &st, WUNTRACED | WNOHANG) == p, 0), printf(" %x\n", st);
    kill(p, SIGKILL), waitpid(p, &st, 0);
    puts("case: groups");
    static const int s[] = {SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU};
    for (int m = 0; m < 3; m++) for (int i = 0; i < 4; i++) {
        char b[80];
        sprintf(b, "%s, signal %d", m == 0 ? "a session's leader and its child" : m == 1 ? "a group" : "the child's own group", s[i]), group(b, s[i], m);
    }
    puts("TEST PASS stoptrace");
}
