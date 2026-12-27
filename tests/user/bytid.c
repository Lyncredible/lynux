// Calls given the number of a thread that isn't its process's first.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static volatile int *sh;
static char word[8] = "before";
static void *thread(void *a) {
    struct timespec ts;
    sh[2] = E(clock_gettime(~(clockid_t)gettid() << 3 | 2, &ts)), sh[3] = E(clock_gettime(~(clockid_t)gettid() << 3 | 6, &ts)), sh[4] = E(clock_gettime(~(clockid_t)getpid() << 3 | 6, &ts)), sh[5] = E(clock_nanosleep(~(clockid_t)gettid() << 3 | 2, 0, &(struct timespec){}, 0));
    sh[6] = getpriority(PRIO_PROCESS, 0), setpriority(PRIO_PROCESS, 0, 7), sh[7] = getpriority(PRIO_PROCESS, 0), sh[8] = getpriority(PRIO_PROCESS, getpid());
    int st, k;
    if (!(k = fork())) _exit(getpriority(PRIO_PROCESS, 0));
    waitpid(k, &st, 0), sh[9] = WEXITSTATUS(st), sh[1] = gettid();
    for (;;) pause();
}
static int put(const char *f, int n) { char b[20]; int fd = open(f, O_WRONLY), r = E(write(fd, b, sprintf(b, "%d", n))); return close(fd), r < 0 ? r : 0; }
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    int k, t;
    sh = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (!(k = fork())) { pthread_t x; pthread_create(&x, 0, thread, 0); for (;;) pause(); }
    while (!sh[1]) usleep(1000);
    usleep(20000), t = sh[1];
    printf("  its own clocks: %d %d %d %d\n", sh[2], sh[3], sh[4], sh[5]);
    printf("  its priority: %d, then %d, the first's %d, its child's %d\n", sh[6], sh[7], sh[8], sh[9]);
    puts("case: by a thread's number");
    printf("  getpgid %d, getsid %d", getpgid(t) == getpgrp(), getsid(t) == getsid(0)), printf(", setpgid %d", E(setpgid(t, 0))), printf(", as group %d\n", E(setpgid(k, t)));
    struct rlimit64 l = {50, 60}, m;
    int r = E(syscall(SYS_prlimit64, t, RLIMIT_NOFILE, &l, 0));
    printf("  prlimit %d", r), syscall(SYS_prlimit64, k, RLIMIT_NOFILE, 0, &m), printf(", the process's %d\n", (int)m.rlim_cur);
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, t};
    struct __user_cap_data_struct d[2];
    printf("  capget %d", E(syscall(SYS_capget, &h, d))), printf(", ioprio_set %d", E(syscall(SYS_ioprio_set, 1, t, 2 << 13 | 3))), printf(", get %d, the first's %d\n", E(syscall(SYS_ioprio_get, 1, t)) & 7, E(syscall(SYS_ioprio_get, 1, k)) & 7);
    printf("  setpriority %d", E(setpriority(PRIO_PROCESS, t, 5))), printf(", get %d", getpriority(PRIO_PROCESS, t)), printf(", the first's %d", getpriority(PRIO_PROCESS, k)), printf(", the first's to 3: %d", E(setpriority(PRIO_PROCESS, k, 3))), printf(", get %d", getpriority(PRIO_PROCESS, t)), setpgid(k, k), printf(", the group's %d", getpriority(PRIO_PGRP, k)), printf(", all to 9: %d", E(setpriority(PRIO_PGRP, k, 9))), printf(", get %d %d\n", getpriority(PRIO_PROCESS, t), getpriority(PRIO_PROCESS, k));
    char b[8] = "";
    struct iovec a = {b, 8}, z = {word, 8};
    printf("  process_vm_readv %d '%s'\n", E(process_vm_readv(t, &a, 1, &z, 1, 0)), b);
    clockid_t c;
    struct timespec ts;
    printf("  clock_getcpuclockid %d", clock_getcpuclockid(t, &c)), printf(", of the first %d", clock_getcpuclockid(k, &c)), c = ~(clockid_t)t << 3 | 6, printf(", as a thread's %d\n", E(clock_gettime(c, &ts)));
    printf("  kcmp %d", E(syscall(SYS_kcmp, t, k, 1, 0, 0))), printf(", move_pages %d", E(syscall(SYS_move_pages, t, 0, 0, 0, 0, 0))), printf(", get_robust_list %d\n", E(syscall(SYS_get_robust_list, t, &c, &ts)));
    mkdir("/tmp", 0755), mkdir("/tmp/cg", 0755), mount("x", "/tmp/cg", "cgroup2", 0, 0), mkdir("/tmp/cg/a", 0755);
    printf("  cgroup.procs %d", put("/tmp/cg/a/cgroup.procs", t));
    char p[80], q[200] = "";
    for (int i = 0; i < 2; i++) { sprintf(p, "/proc/%d/task/%d/cgroup", k, i ? t : k); int fd = open(p, O_RDONLY), n = read(fd, q, 199); q[n > 0 ? n : 0] = 0, close(fd), printf(", %s", strstr(q, "/a\n") ? "moved" : "not"); }
    puts("");
    printf("  fcntl owner %d\n", E(fcntl(0, F_SETOWN, t)));
    kill(k, SIGKILL), waitpid(k, 0, 0), puts("TEST PASS bytid");
}
