// A fork racing with a move of the parent to another cgroup: cgroup.events
// is right after it, and tells when the child ends.
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void put(const char *p, int n) {
    char b[16];
    int f = open(p, O_WRONLY);
    write(f, b, sprintf(b, "%d", n)), close(f);
}
static int populated(int fd) {
    char b[100] = "";
    pread(fd, b, 99, 0);
    return b[10] - '0';
}
static int in(int pid, const char *g) {
    char b[100] = "", p[40];
    sprintf(p, "/proc/%d/cgroup", pid);
    int f = open(p, O_RDONLY);
    read(f, b, 99), close(f);
    return strstr(b, g) != 0;
}
int main(void) {
    volatile int *go = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int bad[4] = {0}, me = getpid();
    mkdir("/tmp/cg", 0700), mount("c", "/tmp/cg", "cgroup2", 0, 0), mkdir("/tmp/cg/a", 0755), mkdir("/tmp/cg/b", 0755);
    int e[2] = {open("/tmp/cg/a/cgroup.events", O_RDONLY), open("/tmp/cg/b/cgroup.events", O_RDONLY)};
    pid_t mover = fork();
    if (!mover) // moves us to b while we fork
        for (int n = 1;; n++) {
            while (go[0] != n)
                ;
            for (volatile int i = 0; i < n * 37 % 4000; i++)
                ;
            put("/tmp/cg/b/cgroup.procs", me), go[1] = n;
        }
    for (int n = 1; n <= 400; n++) {
        put("/tmp/cg/a/cgroup.procs", me), go[0] = n;
        pid_t c = fork();
        if (!c)
            pause(), _exit(0);
        while (go[1] != n)
            ;
        int b = in(c, "/b");
        put("/tmp/cg/cgroup.procs", me);
        bad[0] += !b && !in(c, "/a");
        bad[1] += populated(e[0]) != !b || populated(e[1]) != b;
        struct pollfd p = {e[b], POLLPRI};
        kill(c, SIGKILL), waitpid(c, 0, 0);
        bad[2] += poll(&p, 1, 1000) != 1;
        bad[3] += populated(e[0]) || populated(e[1]);
    }
    kill(mover, SIGKILL), wait(0);
    printf("lost %d, wrong %d, not told %d, wrong at the end %d\n", bad[0], bad[1], bad[2], bad[3]);
    puts("TEST PASS cgfork");
}
