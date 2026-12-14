// cgroup files read like seq_file: text made at offset 0 is what later
// reads of the same open file continue; a new read at 0 refreshes it.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t sleeper(void) {
    pid_t p = fork();
    if (p == 0) {
        pause();
        _exit(0);
    }
    return p;
}
static void join(const char *cg, pid_t p) {
    char b[32];
    int f = open(cg, O_WRONLY);
    int n = snprintf(b, sizeof b, "%d", p);
    if (write(f, b, n) != n)
        perror("join");
    close(f);
}
static int lines(const char *s) {
    int n = 0;
    for (; *s; s++)
        n += *s == '\n';
    return n;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    mkdir("/sys", 0755);
    mkdir("/sys/fs", 0755);
    mkdir("/sys/fs/cgroup", 0755);
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL);
    mkdir("/sys/fs/cgroup/seq", 0755);
    const char *procs = "/sys/fs/cgroup/seq/cgroup.procs";
    pid_t a = sleeper(), b = sleeper(), c = sleeper();
    join(procs, a);
    int f = open(procs, O_RDONLY);
    char buf[256] = {0};
    int n = read(f, buf, 3);
    join(procs, b);
    join(procs, c);
    int m = read(f, buf + n, sizeof buf - 1 - n);
    printf("continued read: lines %d\n", lines(buf));
    memset(buf, 0, sizeof buf);
    pread(f, buf, sizeof buf - 1, 0);
    printf("read at 0: lines %d\n", lines(buf));
    lseek(f, 0, SEEK_SET);
    memset(buf, 0, sizeof buf);
    n = read(f, buf, sizeof buf - 1);
    printf("after lseek 0: lines %d\n", lines(buf));
    close(f);
    (void)m;
    kill(a, SIGKILL);
    kill(b, SIGKILL);
    kill(c, SIGKILL);
    while (wait(NULL) > 0)
        ;
    printf("rmdir: %d\n", rmdir("/sys/fs/cgroup/seq"));
    printf("TEST PASS cgroupseq\n");
    return 0;
}
