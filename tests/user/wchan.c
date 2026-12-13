#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/inotify.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/ptrace.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <unistd.h>
// /proc/PID/wchan, syscall and the top of stack of tasks blocked in
// various syscalls. Identical to Linux 7.0.
static char buf[8192];
static int rd(const char *p) { int fd = open(p, O_RDONLY); if (fd < 0) return -errno; int n = read(fd, buf, sizeof buf - 1); close(fd); if (n < 0) return -1; buf[n] = 0; return n; }
static int futexw = 0;
static void show(const char *tag, pid_t c) {
    usleep(150000);
    char p[64]; sprintf(p, "/proc/%d/wchan", c); rd(p); printf("%s wchan %s", tag, buf);
    sprintf(p, "/proc/%d/syscall", c); rd(p); char *sp = strchr(buf, ' '); if (sp) *sp = 0; printf(" nr %s", buf);
    sprintf(p, "/proc/%d/stack", c); rd(p); char *nl = strchr(buf, '\n'); if (nl) *nl = 0; char *pl = strchr(buf, '+'); if (pl) *pl = 0; printf(" stack %s\n", buf);
    kill(c, SIGKILL); waitpid(c, 0, 0);
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int sv[2], pf[2]; pid_t c;
    printf("first\n");
    if (!(c = fork())) { syscall(SYS_futex, &futexw, FUTEX_WAIT, 0, 0, 0, 0); _exit(0); } show("futex", c);
    if (!(c = fork())) { sigset_t s; sigemptyset(&s); sigsuspend(&s); _exit(0); } show("sigsuspend", c);
    if (!(c = fork())) { select(0, 0, 0, 0, 0); _exit(0); } show("select", c);
    if (!(c = fork())) { poll(0, 0, -1); _exit(0); } show("poll", c);
    if (!(c = fork())) { int e = epoll_create1(0); struct epoll_event ev; epoll_wait(e, &ev, 1, -1); _exit(0); } show("epoll", c);
    if (!(c = fork())) { sigset_t s; sigemptyset(&s); sigaddset(&s, SIGUSR1); sigprocmask(SIG_BLOCK, &s, 0); sigwaitinfo(&s, 0); _exit(0); } show("sigwait", c);
    if (!(c = fork())) { socketpair(AF_UNIX, SOCK_STREAM, 0, sv); read(sv[0], buf, 1); _exit(0); } show("unix stream read", c);
    if (!(c = fork())) { socketpair(AF_UNIX, SOCK_DGRAM, 0, sv); read(sv[0], buf, 1); _exit(0); } show("unix dgram read", c);
    if (!(c = fork())) { socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv); recv(sv[0], buf, 1, 0); _exit(0); } show("unix seqpacket recv", c);
    if (!(c = fork())) { int s = socket(AF_UNIX, SOCK_STREAM, 0); struct sockaddr_un a = {AF_UNIX, "\0wch"}; bind(s, (void *)&a, 6); listen(s, 1); accept(s, 0, 0); _exit(0); } show("unix accept", c);
    if (!(c = fork())) { int s = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a = {AF_INET, htons(4999), {htonl(0x7f000001)}}; bind(s, (void *)&a, sizeof a); listen(s, 1); accept(s, 0, 0); _exit(0); } show("tcp accept", c);
    if (!(c = fork())) { int s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = {AF_INET, htons(4998), {htonl(0x7f000001)}}; bind(s, (void *)&a, sizeof a); recv(s, buf, 1, 0); _exit(0); } show("udp recv", c);
    if (!(c = fork())) { int e = eventfd(0, 0); read(e, buf, 8); _exit(0); } show("eventfd", c);
    if (!(c = fork())) { int i = inotify_init(); read(i, buf, 4096); _exit(0); } show("inotify", c);
    if (!(c = fork())) { sigset_t s; sigemptyset(&s); sigaddset(&s, SIGUSR1); sigprocmask(SIG_BLOCK, &s, 0); int f = signalfd(-1, &s, 0); read(f, buf, 128); _exit(0); } show("signalfd", c);
    if (!(c = fork())) { int f = timerfd_create(CLOCK_MONOTONIC, 0); uint64_t x; read(f, &x, 8); _exit(0); } show("timerfd", c);
    if (!(c = fork())) { int q = msgget(IPC_PRIVATE, 0600); msgrcv(q, buf, 10, 0, 0); _exit(0); } show("msgrcv", c);
    if (!(c = fork())) { int s = semget(IPC_PRIVATE, 1, 0600); struct sembuf b = {0, -1, 0}; semop(s, &b, 1); _exit(0); } show("semop", c);
    int lf = open("/tmp/wlock", O_CREAT | O_RDWR, 0600); flock(lf, LOCK_EX);
    if (!(c = fork())) { int f = open("/tmp/wlock", O_RDWR); flock(f, LOCK_EX); _exit(0); } show("flock", c);
    struct flock fl = {F_WRLCK, SEEK_SET, 0, 0, 0}; int lf2 = open("/tmp/wlock2", O_CREAT | O_RDWR, 0600); fcntl(lf2, F_SETLK, &fl);
    if (!(c = fork())) { int f = open("/tmp/wlock2", O_RDWR); fcntl(f, F_SETLKW, &fl); _exit(0); } show("posix lock", c);
    if (!(c = fork())) { pipe(pf); fcntl(pf[1], F_SETPIPE_SZ, 4096); write(pf[1], buf, 8192); _exit(0); } show("pipe write", c);
    mkfifo("/tmp/wfifo", 0600);
    if (!(c = fork())) { open("/tmp/wfifo", O_RDONLY); _exit(0); } show("fifo open", c);
    if (!(c = fork())) { if (!vfork()) { pause(); _exit(0); } _exit(0); } usleep(100000); show("vfork parent", c);
    if (!(c = fork())) { ptrace(PTRACE_TRACEME, 0, 0, 0); raise(SIGSTOP); _exit(0); } usleep(100000); show("ptrace stop", c);
    if (!(c = fork())) { read(0, buf, 1); _exit(0); } show("tty read", c);
    if (!(c = fork())) { usleep(100000); for (;;); } usleep(200000); show("busy", c);
    if (!(c = fork())) { struct timespec t = {30, 0}; clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &(struct timespec){time(0) + 30, 0}, 0); (void)t; _exit(0); } show("abs nanosleep", c);
    if (!(c = fork())) { pid_t g = fork(); if (!g) pause(); waitid(P_PID, g, 0, WEXITED); _exit(0); } show("waitid", c);
    printf("TEST PASS wchan\n");
    return 0;
}
