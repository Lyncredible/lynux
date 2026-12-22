// kernel.sched_util_clamp_min and _max check each other as Linux's
// sysctl_sched_uclamp_handler: the minimum stays at or under the maximum,
// else EINVAL, also against a racing write of the other; each is 0..1024,
// as is min_rt_default.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void rd(const char *n, char *b) {
    char p[96];
    snprintf(p, sizeof p, "/proc/sys/kernel/%s", n);
    int f = open(p, O_RDONLY);
    memset(b, 0, 32);
    read(f, b, 31);
    close(f);
    b[strcspn(b, "\n")] = 0;
}
static void w(const char *n, const char *v) {
    char p[96], a[32], b[32], c[32];
    snprintf(p, sizeof p, "/proc/sys/kernel/sched_util_clamp_%s", n);
    int f = open(p, O_WRONLY);
    ssize_t r = write(f, v, strlen(v));
    int e = errno;
    close(f);
    rd("sched_util_clamp_min", a); rd("sched_util_clamp_max", b); rd("sched_util_clamp_min_rt_default", c);
    printf("%s <- %s: %zd errno %d, min %s max %s rt %s\n", n, v, r, r < 0 ? e : 0, a, b, c);
}
static int put(const char *n, const char *v) {
    char p[96];
    snprintf(p, sizeof p, "/proc/sys/kernel/sched_util_clamp_%s", n);
    int f = open(p, O_WRONLY);
    int ok = write(f, v, strlen(v)) == (ssize_t)strlen(v);
    close(f);
    return ok;
}
static pthread_barrier_t bar;
static int okp[2];
static void *racer(void *a) {
    int id = (long)a;
    pthread_barrier_wait(&bar);
    okp[id] = id ? put("max", "500") : put("min", "600");
    pthread_barrier_wait(&bar);
    return 0;
}

int main(void) {
    w("max", "1025"); w("max", "-1"); w("max", "512"); w("min", "513"); w("min", "512"); w("min", "100");
    w("max", "99"); w("max", "100"); w("max", "0"); w("min", "0"); w("max", "0"); w("max", "1024"); w("min", "1024");
    w("min", "1025"); w("min", "-1"); w("min", "0");
    w("min_rt_default", "1025"); w("min_rt_default", "-1"); w("min_rt_default", "0"); w("min_rt_default", "2000"); w("min_rt_default", "1024");
    w("max", "10"); w("min_rt_default", "500"); w("max", "1024");
    w("max", "0x10"); w("max", " 1024 "); w("max", "1024 5"); w("min", "");
    // Racing writes of min 600 and max 500 from 100 and 1024: at most one
    // goes through, and the minimum stays at or under the maximum.
    int both = 0, bad = 0;
    char a[32], b[32];
    pthread_barrier_init(&bar, 0, 3);
    for (int i = 0; i < 3000; i++) {
        put("max", "1024");
        put("min", "100");
        pthread_t t[2];
        for (long k = 0; k < 2; k++)
            if (pthread_create(&t[k], 0, racer, (void *)k)) {
                printf("pthread_create failed in round %d\n", i);
                return 1;
            }
        pthread_barrier_wait(&bar);
        pthread_barrier_wait(&bar);
        for (int k = 0; k < 2; k++)
            pthread_join(t[k], 0);
        both += okp[0] && okp[1];
        rd("sched_util_clamp_min", a);
        rd("sched_util_clamp_max", b);
        bad += atoi(a) > atoi(b);
    }
    printf("racing writes both succeeded: %d, min over max: %d\n", both, bad);
    put("min", "0"); // whichever write won the last round
    w("max", "1024");
    w("min", "1024");
    w("min_rt_default", "1024");
    printf("TEST PASS sysuclamp\n");
}
