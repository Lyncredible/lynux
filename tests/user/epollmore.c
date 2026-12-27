// Edge-triggered events of pidfds, inotify, fanotify, message queues, userfaultfds, io_uring rings and seccomp listeners.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/io_uring.h>
#include <linux/seccomp.h>
#include <linux/userfaultfd.h>
#include <mqueue.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int ep, other;
static void watch(int fd) {
    ep = epoll_create1(0);
    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &(struct epoll_event){.events = EPOLLIN | EPOLLOUT | EPOLLPRI | EPOLLET}))
        printf(" add: %s", strerror(errno));
}
// What was told since, and then after wakeups that have nothing to do with it.
static void told(const char *what) {
    struct epoll_event e;
    printf("  %s:", what), usleep(30000);
    while (epoll_wait(ep, &e, 1, 0) == 1)
        printf(" %x", e.events);
    int n = 0;
    for (int i = 0; i < 4; i++)
        eventfd_write(other, 1), eventfd_read(other, &(eventfd_t){0}), usleep(1000), n += epoll_wait(ep, &e, 1, 0);
    printf(n ? ", %d more\n" : "\n", n);
}
static void *touch(void *p) { return *(volatile char *)p = 1, p; }
static void touched(const char *f) { close(open(f, O_CREAT | O_RDWR, 0600)); }
int main(int argc, char **argv) {
    if (argc > 1) return pause();
    char b[4096] __attribute__((aligned(8)));
    int fd, w;
    pid_t p;
    setvbuf(stdout, 0, _IOLBF, 0), alarm(50), other = eventfd(0, 0), mkdir("/tmp", 0777), mkdir("/tmp/em", 0700);
    puts("case: a pidfd");
    if (!(p = fork())) pause();
    fd = syscall(SYS_pidfd_open, p, 0), watch(fd), told("lives"), kill(p, SIGSTOP), told("stopped"), kill(p, SIGKILL), told("dead"), waitpid(p, &w, 0), told("reaped"), close(ep), watch(fd), told("added late"), close(fd), close(ep);
    puts("case: a thread's pidfd, and exec");
    if (!(p = fork())) usleep(100000), execl("/proc/self/exe", "x", "nap", (char *)0), _exit(1);
    fd = syscall(SYS_pidfd_open, p, 0), watch(fd), told("before"), usleep(150000), told("executed"), close(fd), close(ep), kill(p, SIGKILL), waitpid(p, &w, 0);
    puts("case: inotify");
    fd = inotify_init1(IN_NONBLOCK), w = inotify_add_watch(fd, "/tmp/em", IN_CREATE | IN_DELETE), watch(fd), told("idle"), touched("/tmp/em/a"), told("one"), touched("/tmp/em/b"), touched("/tmp/em/c"), told("two more"), read(fd, b, 32), told("one read"), read(fd, b, sizeof b), told("all read"), unlink("/tmp/em/a"), told("one"), unlink("/tmp/em/b"), inotify_rm_watch(fd, w), told("removed"), close(fd), close(ep);
    puts("case: fanotify");
    fd = fanotify_init(FAN_NONBLOCK, O_RDONLY), fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, "/tmp/em/c"), watch(fd), told("idle"), touched("/tmp/em/c"), told("one"), touched("/tmp/em/c"), told("another"), read(fd, b, sizeof b), told("read"), touched("/tmp/em/c"), told("one"), close(fd), close(ep);
    puts("case: a message queue");
    struct mq_attr a = {.mq_maxmsg = 2, .mq_msgsize = 8};
    mq_unlink("/em"), fd = mq_open("/em", O_CREAT | O_RDWR | O_NONBLOCK, 0600, &a), watch(fd), told("empty"), mq_send(fd, "x", 1, 0), told("one"), mq_send(fd, "x", 1, 0), told("full"), mq_receive(fd, b, 8, 0), told("one"), mq_receive(fd, b, 8, 0), told("empty"), mq_send(fd, "x", 1, 0), told("one"), close(fd), close(ep), mq_unlink("/em");
    puts("case: a userfaultfd");
    char *m = mmap(0, 8192, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct uffdio_api api = {.api = UFFD_API};
    struct uffdio_register r = {.range = {(long)m, 8192}, .mode = UFFDIO_REGISTER_MODE_MISSING};
    struct uffdio_zeropage z = {.range = {(long)m, 8192}};
    pthread_t t[2];
    fd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK), ioctl(fd, UFFDIO_API, &api), ioctl(fd, UFFDIO_REGISTER, &r), watch(fd), told("idle"), pthread_create(t, 0, touch, m), told("a fault"), pthread_create(t + 1, 0, touch, m + 4096), told("another"), read(fd, b, 32), told("one read"), read(fd, b, 32), told("both read"), ioctl(fd, UFFDIO_ZEROPAGE, &z), pthread_join(t[0], 0), pthread_join(t[1], 0), told("served"), close(fd), close(ep);
    puts("case: a ring");
    struct io_uring_params q = {0};
    fd = syscall(SYS_io_uring_setup, 2, &q);
    char *g = mmap(0, 4096, 3, MAP_SHARED, fd, 0);
    struct io_uring_sqe *s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
#define AT(o) ((unsigned *)(g + (o)))
#define NOP() (s[0].opcode = IORING_OP_NOP, *AT(q.sq_off.array) = 0, *AT(q.sq_off.array + 4) = 0, ++*AT(q.sq_off.tail), syscall(SYS_io_uring_enter, fd, 1, 0, 0, 0, 0))
    watch(fd), told("idle"), NOP(), told("one"), NOP(), told("another"), *AT(q.cq_off.head) = *AT(q.cq_off.tail), told("reaped"), NOP(), told("one"), close(fd), close(ep);
    puts("case: a seccomp listener");
    struct sock_filter f[] = {{0x20, 0, 0, 0}, {0x15, 0, 1, SYS_getppid}, {0x06, 0, 0, SECCOMP_RET_USER_NOTIF}, {0x06, 0, 0, SECCOMP_RET_ALLOW}};
    struct sock_fprog prog = {4, f};
    int c[2];
    pipe(c);
    if (!(p = fork())) {
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), fd = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog), write(c[1], &fd, 4), usleep(300000), syscall(SYS_getppid), usleep(200000), syscall(SYS_getppid), _exit(0);
    }
    read(c[0], &w, 4), fd = syscall(SYS_pidfd_getfd, syscall(SYS_pidfd_open, p, 0), w, 0), watch(fd), told("idle");
    struct seccomp_notif *nf = (void *)b;
    struct seccomp_notif_resp rs = {0};
    usleep(300000), told("a call"), memset(b, 0, sizeof *nf), ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, nf), told("received"), rs.id = nf->id, ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &rs), told("answered"), usleep(250000), told("another"), memset(b, 0, sizeof *nf), ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, nf), rs.id = nf->id, ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &rs), waitpid(p, &w, 0), told("gone"), close(fd), close(ep);
    puts("TEST PASS epollmore");
}
