// Real-time scheduling limits, interval reporting and peer rotation.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { perror(#x); _exit(1); } } while (0)
#define DIR "/proc/sys/kernel/"

static void policy(int type, int priority) {
    struct sched_param p = {priority};
    CHECK(sched_setscheduler(0, type, &p) == 0);
}

static void set_slice(const char *value) {
    int fd = open(DIR "sched_rr_timeslice_ms", O_RDWR);
    CHECK(fd >= 0);
    ssize_t n = write(fd, value, strlen(value));
    int e = errno;
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    char buf[32] = {};
    CHECK(read(fd, buf, sizeof buf - 1) > 0);
    close(fd);
    buf[strcspn(buf, "\n")] = 0;
    struct timespec ts;
    CHECK(sched_rr_get_interval(0, &ts) == 0);
    printf("%s: %zd %s read %s interval %ld.%09ld\n", value, n,
           n < 0 ? strerrorname_np(e) : "ok", buf, ts.tv_sec, ts.tv_nsec);
}

static long long cpu_ns(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) == 0);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void progress(int rr) {
    volatile int *ran = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(ran != MAP_FAILED);
    policy(rr ? SCHED_RR : SCHED_FIFO | SCHED_RESET_ON_FORK, 20);
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        *ran = 1;
        _exit(0);
    }
    long long start = cpu_ns();
    while (!*ran && cpu_ns() - start < 1500000000LL) {}
    int saw = *ran;
    policy(SCHED_OTHER, 0);
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && st == 0);
    printf("%s ran %d\n", rr ? "RR peer" : "fair child", saw);
    CHECK(munmap((void *)ran, 4096) == 0);
}

static void set_ctl(const char *name, const char *value) {
    int fd = open(name, O_WRONLY);
    CHECK(fd >= 0 && write(fd, value, strlen(value)) == (ssize_t)strlen(value));
    close(fd);
}

int main(void) {
    setbuf(stdout, NULL);
    alarm(15);
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(0, &cpus);
    CHECK(sched_setaffinity(0, sizeof cpus, &cpus) == 0);
    policy(SCHED_RR, 20);
    const char *vals[] = {"25", "1500", "0", "-1", "2147483648", "0x10", "7 bad", "75", "100"};
    for (int i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) set_slice(vals[i]);
    policy(SCHED_OTHER, 0);
    progress(1);
    // Leave bandwidth for the fair child even with a second CPU idle.
    set_ctl(DIR "sched_rt_runtime_us", "100000");
    progress(0);
    // One tick spans a full period. A FIFO loop must still be throttled.
    set_ctl(DIR "sched_rt_runtime_us", "-1");
    set_ctl(DIR "sched_rt_period_us", "1000");
    set_ctl(DIR "sched_rt_runtime_us", "500");
    puts("short period");
    progress(0);
    puts("TEST PASS rtslice");
}
