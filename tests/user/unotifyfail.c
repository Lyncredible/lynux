// SECCOMP_IOCTL_NOTIF_ADDFD, with and without SEND, when the descriptor can't
// be installed: the notification still takes a reply.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static int listener(void) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {4, f};
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &p);
}

static void kid(int s, int limit) {
    int l = listener();
    send(s, &l, 4, 0);
    char c;
    read(s, &c, 1); // the parent has taken the listener
    close(l);
    if (limit) {
        struct rlimit r = {0, 1024};
        setrlimit(RLIMIT_NOFILE, &r);
    }
    for (int i = 0; i < 2; i++) {
        errno = 0;
        long v = syscall(SYS_getppid);
        printf("  kid got %ld %s\n", v, v < 0 ? err(v) : "");
        fflush(stdout);
    }
    _exit(0);
}

static void run(const char *what, int limit, unsigned flags, unsigned newfd) {
    int sv[2], l, st;
    printf("== %s\n", what);
    fflush(stdout);
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    pid_t p = fork();
    if (!p)
        kid(sv[1], limit);
    read(sv[0], &l, 4);
    int pf = syscall(SYS_pidfd_open, p, 0);
    int fd = syscall(SYS_pidfd_getfd, pf, l, 0);
    write(sv[0], "x", 1);
    for (int i = 0; i < 2; i++) {
        struct seccomp_notif n = {0};
        long r = ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &n);
        struct seccomp_notif_addfd a = {.id = n.id, .flags = flags, .srcfd = 1, .newfd = newfd};
        r = ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &a);
        printf("  addfd: %s\n", err(r));
        printf("  valid: %s\n", err(ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &n.id)));
        r = ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &a);
        printf("  again: %s\n", err(r));
        fflush(stdout);
        struct seccomp_notif_resp s = {.id = n.id, .val = 5 + i};
        r = ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &s);
        usleep(20000);
        printf("  send: %s\n", err(r));
        fflush(stdout);
    }
    waitpid(p, &st, 0);
    close(fd);
    close(pf);
    close(sv[0]);
    close(sv[1]);
}

int main(void) {
    run("no room, send", 1, SECCOMP_ADDFD_FLAG_SEND, 0);
    run("no room", 1, 0, 0);
    run("past the limit, setfd and send", 1, SECCOMP_ADDFD_FLAG_SEND | SECCOMP_ADDFD_FLAG_SETFD, 50);
    run("setfd", 0, SECCOMP_ADDFD_FLAG_SETFD, 50);
    puts("TEST PASS unotifyfail");
    return 0;
}
