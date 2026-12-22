// kernel.threads-max: its range, and fork and thread creation failing
// with EAGAIN at the limit, for root too.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int wr(const char *v) {
    int fd = open("/proc/sys/kernel/threads-max", O_WRONLY);
    int r = write(fd, v, strlen(v));
    int e = errno;
    close(fd);
    return r < 0 ? -e : r;
}

static void *idle(void *a) {
    return a;
}

int main(void) {
    char old[32] = {0};
    int fd = open("/proc/sys/kernel/threads-max", O_RDONLY);
    if (fd < 0 || read(fd, old, sizeof old - 1) <= 0) {
        printf("read: errno %d\n", errno);
        return 1;
    }
    close(fd);
    const char *vals[] = {"0", "-1", "1073741824", "1", "19", "1073741823"};
    for (int i = 0; i < 6; i++)
        printf("write %s: %d\n", vals[i], wr(vals[i]));
    char b[32] = {0};
    fd = open("/proc/sys/kernel/threads-max", O_RDONLY);
    if (read(fd, b, sizeof b - 1) < 0)
        printf("reread: errno %d\n", errno);
    close(fd);
    printf("now %s", b);

    // At 1 every system is at its limit.
    wr("1");
    pid_t p = fork();
    if (!p)
        _exit(0);
    printf("fork at limit: %d errno %d\n", p < 0 ? -1 : 0, p < 0 ? errno : 0);
    if (p > 0)
        waitpid(p, 0, 0);
    pthread_t t;
    int r = pthread_create(&t, 0, idle, 0);
    printf("pthread_create at limit: %d\n", r);
    if (!r)
        pthread_join(t, 0);
    wr(old);
    p = fork();
    if (!p)
        _exit(0);
    printf("fork after restore: %d\n", p > 0);
    waitpid(p, 0, 0);
    printf("TEST PASS threadsmax\n");
    return 0;
}
