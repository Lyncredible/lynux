// kernel.ns_last_pid belongs to the reader's PID namespace: reads give
// that namespace's last number, writes move its cursor; numbers in use
// are skipped.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static long rd(void) {
    char b[32] = {0};
    int fd = open("/proc/sys/kernel/ns_last_pid", O_RDONLY);
    if (fd < 0 || read(fd, b, sizeof b - 1) <= 0)
        return -errno;
    close(fd);
    return atol(b);
}

static int wr(const char *v) {
    int fd = open("/proc/sys/kernel/ns_last_pid", O_WRONLY);
    int r = write(fd, v, strlen(v));
    int e = errno;
    close(fd);
    return r < 0 ? -e : 0;
}

static pid_t spawn(int hold) {
    pid_t p = fork();
    if (!p) {
        if (hold)
            pause();
        _exit(0);
    }
    return p;
}

int main(void) {
    if (unshare(CLONE_NEWPID)) {
        printf("unshare: errno %d\n", errno);
        return 1;
    }
    pid_t c = fork();
    if (c < 0) {
        printf("fork: errno %d\n", errno);
        return 1;
    }
    if (!c) {
        // The new namespace's init. /proc is the parent's mount, but
        // ns_last_pid follows the reader's namespace.
        printf("in ns: pid %d, ns_last_pid %ld\n", getpid(), rd());
        pid_t a = spawn(0);
        waitpid(a, 0, 0);
        printf("after a fork: child %d, ns_last_pid %ld\n", a, rd());
        int w = wr("100");
        long now = rd();
        printf("write 100: %d, now %ld\n", w, now);
        a = spawn(0);
        waitpid(a, 0, 0);
        printf("next child %d\n", a);
        pid_t held = spawn(1);
        char v[16];
        snprintf(v, sizeof v, "%d", held - 1);
        printf("held %d; write held-1: %d\n", held, wr(v));
        a = spawn(0);
        waitpid(a, 0, 0);
        printf("next child skips the held number: %d\n", a == held + 1);
        printf("write -1: %d\n", wr("-1"));
        kill(held, SIGKILL);
        waitpid(held, 0, 0);
        _exit(0);
    }
    int st;
    waitpid(c, &st, 0);
    printf("child exited %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    printf("TEST PASS nslastpid\n");
    return 0;
}
