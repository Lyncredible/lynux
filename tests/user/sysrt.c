// kernel.sched_rt_period_us and sched_rt_runtime_us check each other as
// Linux's sched_rt_handler: the runtime fits the period unless unlimited
// (-1), else EINVAL; and the RT bandwidth covers the deadline servers'
// reservations (two of 50 ms a second per CPU), else EBUSY. A refused
// write leaves both values as they were, also against a racing write of
// the other entry.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void w(const char *n, const char *v) {
    char p[96], a[32] = {0}, b[32] = {0};
    snprintf(p, sizeof p, "/proc/sys/kernel/%s", n);
    int f = open(p, O_WRONLY);
    ssize_t r = write(f, v, strlen(v));
    int e = errno;
    close(f);
    f = open("/proc/sys/kernel/sched_rt_period_us", O_RDONLY); read(f, a, 31); close(f);
    f = open("/proc/sys/kernel/sched_rt_runtime_us", O_RDONLY); read(f, b, 31); close(f);
    a[strcspn(a, "\n")] = 0; b[strcspn(b, "\n")] = 0;
    printf("%s <- %s: %zd errno %d, period %s runtime %s\n", n, v, r, r < 0 ? e : 0, a, b);
}
static int put(const char *n, const char *v) {
    char p[96];
    snprintf(p, sizeof p, "/proc/sys/kernel/%s", n);
    int f = open(p, O_WRONLY);
    int ok = write(f, v, strlen(v)) == (ssize_t)strlen(v);
    close(f);
    return ok;
}
static long get(const char *n) {
    char p[96], b[32] = {0};
    snprintf(p, sizeof p, "/proc/sys/kernel/%s", n);
    int f = open(p, O_RDONLY);
    read(f, b, 31);
    close(f);
    return atol(b);
}
static pthread_barrier_t bar;
static int okp[2];
static void *racer(void *a) {
    int id = (long)a;
    pthread_barrier_wait(&bar);
    okp[id] = id ? put("sched_rt_runtime_us", "1000000") : put("sched_rt_period_us", "950000");
    pthread_barrier_wait(&bar);
    return 0;
}

int main(void) {
    const char *rv[] = {"-1", "-2", "0", "1", "49999", "50000", "50001", "100000", "999999", "1000000", "1000001", "950000"};
    for (int i = 0; i < 12; i++) w("sched_rt_runtime_us", rv[i]);
    const char *pv[] = {"0", "-1", "1", "949999", "950000", "1000000", "2000000", "9500000", "9500144", "9500145", "100000000", "2147483647", "1000000"};
    for (int i = 0; i < 13; i++) w("sched_rt_period_us", pv[i]);
    w("sched_rt_runtime_us", "-1");
    const char *pv2[] = {"1", "100", "1000", "2147483647", "1000000"};
    for (int i = 0; i < 5; i++) w("sched_rt_period_us", pv2[i]);
    w("sched_rt_runtime_us", "950000");
    // Racing writes of period 950000 and runtime 1000000 from 1000000 and
    // 950000: at most one may go through, and the pair stays valid.
    int both = 0, bad = 0;
    pthread_barrier_init(&bar, 0, 3);
    for (int i = 0; i < 3000; i++) {
        put("sched_rt_runtime_us", "950000");
        put("sched_rt_period_us", "1000000");
        pthread_t t[2];
        for (long k = 0; k < 2; k++)
            if (pthread_create(&t[k], 0, racer, (void *)k)) {
                // Not left waiting at a barrier the thread never reaches.
                printf("pthread_create failed in round %d\n", i);
                return 1;
            }
        pthread_barrier_wait(&bar);
        pthread_barrier_wait(&bar);
        for (int k = 0; k < 2; k++)
            pthread_join(t[k], 0);
        both += okp[0] && okp[1];
        bad += get("sched_rt_runtime_us") > get("sched_rt_period_us");
    }
    printf("racing writes both succeeded: %d, runtime over period: %d\n", both, bad);
    put("sched_rt_period_us", "1000000");
    w("sched_rt_runtime_us", "950000");
    printf("TEST PASS sysrt\n");
}
