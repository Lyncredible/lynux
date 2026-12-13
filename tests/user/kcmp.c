// kcmp(2) compares kernel objects shared between tasks; restart_syscall(2)
// called directly has nothing to restart.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kcmp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/sem.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))

static long kcmp(int a, int b, int type, long x, long y) {
    return syscall(SYS_kcmp, a, b, type, x, y);
}

// Distinct objects order consistently in both directions.
static void differ(int a, int b, int type, long x, long y) {
    long r = kcmp(a, b, type, x, y), s = kcmp(b, a, type, y, x);
    CHECK((r == 1 && s == 2) || (r == 2 && s == 1));
}

static char stack[65536];
static int thread_fn(void *arg) { (void)arg; pause(); return 0; }

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    int me = getpid();
    int p[2];
    CHECK(!pipe(p));
    int d = dup(p[0]);

    ERR(kcmp(me, me, KCMP_TYPES, 0, 0), EINVAL);
    ERR(kcmp(me, me, -1, 0, 0), EINVAL);
    ERR(kcmp(me, 999999, KCMP_VM, 0, 0), ESRCH);
    ERR(kcmp(999999, me, KCMP_VM, 0, 0), ESRCH);
    ERR(kcmp(0, me, KCMP_VM, 0, 0), ESRCH);
    ERR(kcmp(me, me, KCMP_FILE, p[0], 99), EBADF);
    ERR(kcmp(me, me, KCMP_FILE, 99, p[0]), EBADF);
    CHECK(kcmp(me, me, KCMP_FILE, p[0], d) == 0);
    differ(me, me, KCMP_FILE, p[0], p[1]);
    for (int t = KCMP_VM; t <= KCMP_SYSVSEM; t++)
        CHECK(kcmp(me, me, t, 0, 0) == 0);
    long r = syscall(219);
    CHECK(r == -1 && errno == EINTR);
    puts("self ok");

    // Epoll targets: the n-th file registered under a descriptor number.
    int e = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN};
    CHECK(epoll_ctl(e, EPOLL_CTL_ADD, p[0], &ev) == 0 && epoll_ctl(e, EPOLL_CTL_ADD, d, &ev) == 0);
    struct kcmp_epoll_slot s0 = {e, p[0], 0}, s1 = {e, p[0], 1}, s2 = {e, p[1], 0};
    struct kcmp_epoll_slot s3 = {p[0], p[0], 0}, s4 = {99, 0, 0}, sd = {e, d, 0};
    CHECK(kcmp(me, me, KCMP_EPOLL_TFD, p[0], (long)&s0) == 0);
    CHECK(kcmp(me, me, KCMP_EPOLL_TFD, d, (long)&sd) == 0);
    ERR(kcmp(me, me, KCMP_EPOLL_TFD, p[0], (long)&s1), ENOENT);
    ERR(kcmp(me, me, KCMP_EPOLL_TFD, p[0], (long)&s2), ENOENT);
    ERR(kcmp(me, me, KCMP_EPOLL_TFD, p[0], (long)&s3), EINVAL);
    ERR(kcmp(me, me, KCMP_EPOLL_TFD, p[0], (long)&s4), EBADF);
    ERR(kcmp(me, me, KCMP_EPOLL_TFD, 99, 8L), EFAULT);
    ERR(kcmp(me, me, KCMP_EPOLL_TFD, 99, (long)&s0), EBADF);
    long a = kcmp(me, me, KCMP_EPOLL_TFD, p[1], (long)&s0);
    CHECK(a == kcmp(me, me, KCMP_FILE, p[1], p[0]) && a != 0);
    puts("epoll ok");

    // A forked child shares open files but not the tables holding them.
    int c = fork();
    if (!c) { pause(); _exit(0); }
    CHECK(kcmp(me, c, KCMP_FILE, p[0], p[0]) == 0);
    CHECK(kcmp(me, c, KCMP_FILE, p[0], d) == 0);
    differ(me, c, KCMP_VM, 0, 0);
    differ(me, c, KCMP_FILES, 0, 0);
    differ(me, c, KCMP_FS, 0, 0);
    differ(me, c, KCMP_SIGHAND, 0, 0);
    CHECK(kcmp(me, c, KCMP_IO, 0, 0) == 0);
    CHECK(kcmp(me, c, KCMP_SYSVSEM, 0, 0) == 0);

    // Using SEM_UNDO gives this process its own undo list.
    int sem = semget(IPC_PRIVATE, 1, 0600);
    struct sembuf op = {0, 1, SEM_UNDO};
    CHECK(sem >= 0 && semop(sem, &op, 1) == 0);
    differ(me, c, KCMP_SYSVSEM, 0, 0);
    CHECK(semctl(sem, 0, IPC_RMID) == 0);
    kill(c, SIGKILL);
    CHECK(waitpid(c, 0, 0) == c);

    // A thread shares everything with its group.
    int t = clone(thread_fn, stack + sizeof stack,
                  CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM, 0);
    CHECK(t > 0);
    for (int ty = KCMP_VM; ty <= KCMP_SYSVSEM; ty++)
        CHECK(kcmp(me, t, ty, 0, 0) == 0);
    CHECK(kcmp(me, t, KCMP_FILE, p[0], p[0]) == 0);
    puts("tasks ok");

    // Without ptrace access to the other task.
    c = fork();
    if (!c) {
        CHECK(setresuid(1000, 1000, 1000) == 0);
        ERR(kcmp(getpid(), getppid(), KCMP_VM, 0, 0), EPERM);
        ERR(kcmp(getppid(), getpid(), KCMP_VM, 0, 0), EPERM);
        CHECK(kcmp(getpid(), getpid(), KCMP_VM, 0, 0) == 0);
        _exit(0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("TEST PASS kcmp");
    return 0;
}
