// A thread that isn't the first execs: it takes the process over, with its number.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <linux/futex.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <dirent.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static int sv[2], old;
static volatile int *words;
static int polls(int fd) { struct pollfd p = {fd, POLLIN}; int r = poll(&p, 1, 0); return r < 0 ? -errno : p.revents; }
static int send_(int fd, int s, int f) { return E(syscall(SYS_pidfd_send_signal, fd, s, 0, f)); }
static void *body(void *a) {
    char b[20], *v[] = {"x", a, b, 0};
    sprintf(b, "%d", (int)syscall(SYS_gettid));
    int t = syscall(SYS_gettid), fd = syscall(SYS_pidfd_open, t, O_EXCL);
    char c[CMSG_SPACE(4)] = {0};
    struct iovec io = {&t, 4};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(4), memcpy(CMSG_DATA(h), &fd, 4);
    if (*(char *)a == 'r' || *(char *)a == 'p') {
        static struct robust_list_head hd;
        struct robust_list *n = (void *)words;
        words[8] = *(char *)a == 'r' ? t : getpid(), n->next = &hd.list, hd.list.next = n, hd.futex_offset = 32;
        syscall(SYS_set_robust_list, &hd, sizeof hd);
    }
    sendmsg(sv[1], &m, 0), usleep(50000), execv("/proc/self/exe", v);
    return 0;
}
static void *holds(void *a) { pause(); return 0; }
static int image(char **v) {
    int was = atoi(v[2]), p = getpid(), n = 0;
    struct dirent *e;
    DIR *d = opendir("/proc/self/task");
    char b[300] = "", l[100];
    while ((e = readdir(d))) if (*e->d_name != '.') n++, strcpy(b, atoi(e->d_name) == p ? "the pid" : "other");
    if (*v[1] == 'a') {
        printf("  gettid is %s, tasks %d: %s\n", syscall(SYS_gettid) == p ? "the pid" : syscall(SYS_gettid) == was ? "the old" : "?", n, b);
        sprintf(l, "/proc/%d/status", was), printf("  the old number: proc %d, tgkill %d, kill %d\n", E(access(l, 0)), E(syscall(SYS_tgkill, p, was, 0)), E(kill(was, 0)));
        printf("  tgkill to the pid %d, tkill %d, priority %d\n", E(syscall(SYS_tgkill, p, p, 0)), E(syscall(SYS_tkill, p, 0)), E(getpriority(0, p)));
        pthread_t t;
        printf("  a pidfd of the pid %d, main thread by number %d\n", E(syscall(SYS_pidfd_open, p, 0)) > 0, E(syscall(SYS_pidfd_open, p, O_EXCL)) > 0);
    }
    pause();
    return 9;
}
static int start(char *mode, int *t, int *fd) {
    int p = fork();
    if (!p) { pthread_t x; pthread_create(&x, 0, body, mode), pause(); }
    char c[CMSG_SPACE(4)] = {0};
    struct iovec io = {t, 4};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
    recvmsg(sv[0], &m, 0), memcpy(fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), 4);
    return p;
}
static const char *who(int p, int k, int t) { return p == k ? "pid" : p == t ? "tid" : p ? "?" : "0"; }
int main(int c, char **v) {
    if (c > 1) return image(v);
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    int t, fd, st, k;
    socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv);
    puts("case: numbers");
    k = start("a", &t, &fd);
    int a = syscall(SYS_pidfd_open, k, 0), b = syscall(SYS_pidfd_open, k, O_EXCL);
    printf("  before %x %x %x\n", polls(a), polls(b), polls(fd)), usleep(200000), printf("  after %x %x %x\n", polls(a), polls(b), polls(fd));
    printf("  signals: the thread's %d, the process's %d %d\n", send_(fd, 0, 0), send_(a, 0, 1), send_(b, 0, 0));
    printf("  kill as a thread %d", send_(b, SIGKILL, 0)), printf(", wait %s", who(waitpid(k, &st, 0), k, t)), printf(" %x, %x %x %x\n", st, polls(a), polls(b), polls(fd));
    puts("case: tgkill");
    k = start("b", &t, &fd), usleep(200000), printf("  old %d, pid %d", E(syscall(SYS_tgkill, k, t, SIGTERM)), E(syscall(SYS_tgkill, k, k, SIGTERM))), printf(", wait %s", who(waitpid(k, &st, 0), k, t)), printf(" %x\n", st);
    puts("case: robust futexes");
    for (int i = 0; i < 2; i++) {
        words = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        k = start(i ? "r" : "p", &t, &fd), usleep(200000);
        printf("  held by %s: %s%s\n", i ? "the thread" : "the pid's number", who(words[8] & FUTEX_TID_MASK, k, t), words[8] & FUTEX_OWNER_DIED ? ", died" : ""), kill(k, SIGKILL), waitpid(k, 0, 0);
    }
    puts("case: traced");
    k = start("b", &t, &fd), ptrace(PTRACE_SEIZE, k, 0, PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT), ptrace(PTRACE_SEIZE, t, 0, PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT);
    for (int i = 0; i < 12; i++) {
        int r = waitpid(-1, &st, __WALL);
        unsigned long m = 0;
        if (r <= 0) break;
        printf("  %s %x", who(r, k, t), st);
        if (st >> 16) ptrace(PTRACE_GETEVENTMSG, r, 0, &m), printf(" message %s", m == t ? "tid" : m == k ? "pid" : "number");
        puts("");
        if (WIFEXITED(st) || WIFSIGNALED(st)) { if (r == k) break; continue; }
        int ex = st >> 16 == PTRACE_EVENT_EXEC;
        ptrace(PTRACE_CONT, r, 0, 0);
        if (ex) usleep(50000), kill(k, SIGKILL);
    }
    puts("case: the exit stop");
    for (int i = 0; i < 4; i++) {
        k = fork();
        if (!k) { pthread_t x; if (i & 1) pthread_create(&x, 0, holds, 0); pause(); }
        usleep(20000), ptrace(PTRACE_SEIZE, k, 0, PTRACE_O_TRACEEXIT), kill(k, SIGKILL);
        int r = waitpid(k, &st, __WALL);
        printf("  threads %d: %s %x", 1 + (i & 1), who(r, k, 0), st);
        if (i & 2) kill(k, SIGKILL), usleep(20000), printf(", killed again %d", waitpid(k, &st, __WALL | WNOHANG));
        ptrace(PTRACE_CONT, k, 0, 0), r = waitpid(k, &st, __WALL), printf(", then %s %x\n", who(r, k, 0), st);
    }
    // Both on one CPU: the other thread's end doesn't end the stop.
    for (int i = 0; i < 5; i++) {
        k = fork();
        if (!k) { cpu_set_t c; CPU_ZERO(&c); CPU_SET(0, &c); sched_setaffinity(0, sizeof c, &c); pthread_t x; pthread_create(&x, 0, holds, 0), pause(); }
        usleep(20000), ptrace(PTRACE_SEIZE, k, 0, PTRACE_O_TRACEEXIT), kill(k, SIGKILL), usleep(100000);
        int r = waitpid(k, &st, __WALL | WNOHANG);
        printf("  one CPU: %s %x", who(r, k, 0), st), printf(", still %d", waitpid(k, &st, __WALL | WNOHANG)), printf(", goes on %d", E(ptrace(PTRACE_CONT, k, 0, 0))), r = waitpid(k, &st, __WALL), printf(", then %s %x\n", who(r, k, 0), st);
    }
    // It ends by itself, and is killed in the stop.
    k = fork();
    if (!k) usleep(50000), _exit(3);
    ptrace(PTRACE_SEIZE, k, 0, PTRACE_O_TRACEEXIT), waitpid(k, &st, __WALL), printf("  by itself: %x", st), kill(k, SIGKILL), usleep(20000), printf(", killed %s", who(waitpid(k, &st, __WALL | WNOHANG), k, 0)), ptrace(PTRACE_CONT, k, 0, 0), printf(" %x\n", st);
    puts("TEST PASS execthr");
}
