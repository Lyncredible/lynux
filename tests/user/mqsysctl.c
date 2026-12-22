// /proc/sys/fs/mqueue: writable per IPC namespace, range-checked, and
// used by mq_open (defaults, and limits for callers without
// CAP_SYS_RESOURCE).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *names[] = {"msg_max", "msgsize_max", "queues_max", "msg_default", "msgsize_default"};

static long get(const char *n) {
    char p[64], b[32] = {0};
    snprintf(p, sizeof p, "/proc/sys/fs/mqueue/%s", n);
    int fd = open(p, O_RDONLY);
    read(fd, b, sizeof b - 1);
    close(fd);
    return atol(b);
}

static int put(const char *n, const char *v) {
    char p[64];
    snprintf(p, sizeof p, "/proc/sys/fs/mqueue/%s", n);
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -errno;
    int r = write(fd, v, strlen(v));
    int e = errno;
    close(fd);
    return r < 0 ? -e : r;
}

static void all(const char *label) {
    printf("%s:", label);
    for (int i = 0; i < 5; i++)
        printf(" %s=%ld", names[i], get(names[i]));
    printf("\n");
}

static void w(const char *n, const char *v) {
    char s[32];
    snprintf(s, sizeof s, "%s", v);
    s[strcspn(s, "\n")] = 0;
    printf("write %s=%s: %d\n", n, s, put(n, v));
}

static void opened(const char *label, const char *name, long maxmsg, long msgsize) {
    struct mq_attr a = {0, maxmsg, msgsize, 0}, g;
    mq_unlink(name);
    mqd_t q = mq_open(name, O_RDWR | O_CREAT, 0600, maxmsg ? &a : 0);
    if (q < 0) {
        printf("%s: errno %d\n", label, errno);
        return;
    }
    mq_getattr(q, &g);
    printf("%s: maxmsg %ld msgsize %ld\n", label, g.mq_maxmsg, g.mq_msgsize);
    mq_close(q);
    mq_unlink(name);
}

int main(void) {
    all("defaults");
    struct stat_like {
        int x;
    };
    // Modes.
    char p[64];
    for (int i = 0; i < 5; i++) {
        snprintf(p, sizeof p, "/proc/sys/fs/mqueue/%s", names[i]);
        printf("%s writable %d\n", names[i], access(p, W_OK) == 0);
    }
    // Ranges.
    w("msg_max", "0\n");
    w("msg_max", "65537\n");
    w("msg_max", "65536\n");
    w("msgsize_max", "127\n");
    w("msgsize_max", "16777217\n");
    w("msg_default", "0\n");
    w("msg_default", "65537\n");
    w("msgsize_default", "127\n");
    w("msgsize_default", "16777217\n");
    w("queues_max", "-1\n");
    w("queues_max", "abc\n");
    all("after range checks");
    // Defaults for mq_open without attributes: capped by the maxima.
    w("msg_max", "5\n");
    w("msgsize_max", "300\n");
    w("msg_default", "3\n");
    w("msgsize_default", "200\n");
    opened("default attrs", "/s1", 0, 0);
    w("msg_default", "8\n");
    w("msgsize_default", "400\n");
    opened("defaults over the maxima", "/s1", 0, 0);
    opened("root over the maxima", "/s1", 7, 500);
    // Without CAP_SYS_RESOURCE: the maxima limit attributes, queues_max
    // the number of queues.
    pid_t c = fork();
    if (c == 0) {
        setgid(65534);
        setuid(65534);
        opened("user at the maxima", "/u1", 5, 300);
        opened("user over msg_max", "/u1", 6, 300);
        opened("user over msgsize_max", "/u1", 5, 301);
        _exit(0);
    }
    waitpid(c, 0, 0);
    w("queues_max", "1\n");
    mq_unlink("/q1");
    mq_unlink("/q2");
    c = fork();
    if (c == 0) {
        setgid(65534);
        setuid(65534);
        mqd_t a = mq_open("/q1", O_RDWR | O_CREAT, 0600, 0);
        printf("user first queue: %d\n", a >= 0);
        mqd_t b = mq_open("/q2", O_RDWR | O_CREAT, 0600, 0);
        printf("user second queue: %d errno %d\n", b >= 0, b < 0 ? errno : 0);
        _exit(0);
    }
    waitpid(c, 0, 0);
    mqd_t r = mq_open("/q2", O_RDWR | O_CREAT, 0600, 0);
    printf("root second queue: %d\n", r >= 0);
    mq_unlink("/q1");
    mq_unlink("/q2");
    // queues_max is unsigned in the kernel: -1 is no limit.
    w("queues_max", "-1\n");
    c = fork();
    if (c == 0) {
        setgid(65534);
        setuid(65534);
        mqd_t a = mq_open("/q1", O_RDWR | O_CREAT, 0600, 0);
        mqd_t b = mq_open("/q2", O_RDWR | O_CREAT, 0600, 0);
        printf("user with queues_max -1: %d %d\n", a >= 0, b >= 0);
        _exit(0);
    }
    waitpid(c, 0, 0);
    mq_unlink("/q1");
    mq_unlink("/q2");
    w("queues_max", "1\n");
    // Per IPC namespace.
    c = fork();
    if (c == 0) {
        unshare(CLONE_NEWIPC);
        all("new ipc namespace");
        w("msg_max", "7\n");
        _exit(0);
    }
    waitpid(c, 0, 0);
    all("this namespace");
    // An fd opened before unshare(CLONE_NEWIPC) stays with the namespace
    // it was opened in; a fresh open sees the new one.
    c = fork();
    if (c == 0) {
        int fd = open("/proc/sys/fs/mqueue/msg_max", O_RDWR);
        unshare(CLONE_NEWIPC);
        char b[32] = {0};
        pread(fd, b, sizeof b - 1, 0);
        b[strcspn(b, "\n")] = 0;
        printf("old fd after unshare: %s, fresh open: %ld\n", b, get("msg_max"));
        lseek(fd, 0, SEEK_SET);
        ssize_t wr = write(fd, "6\n", 2);
        printf("write through old fd: %zd errno %d\n", wr, wr < 0 ? errno : 0);
        printf("new namespace after it: %ld\n", get("msg_max"));
        _exit(0);
    }
    waitpid(c, 0, 0);
    printf("this namespace after the old fd's write: %ld\n", get("msg_max"));
    w("msg_max", "10\n");
    w("msgsize_max", "8192\n");
    w("queues_max", "256\n");
    w("msg_default", "10\n");
    w("msgsize_default", "8192\n");
    all("restored");
    printf("TEST PASS mqsysctl\n");
    return 0;
}
