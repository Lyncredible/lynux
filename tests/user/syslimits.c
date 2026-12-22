// Sysctl limits bounded by another value, as Linux 7.0's: the deadline
// period minimum goes up to the maximum and the maximum from the minimum
// (extra1/extra2); and a kexec
// load limit, -1 (none) at first, takes only values from 0 under its
// current one (kexec_limit_handler), so of two racing writers of the same
// value one fails.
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
static void w(const char *n, const char *v, const char *o1, const char *o2) {
    char p[96], a[32], b[32];
    snprintf(p, sizeof p, "/proc/sys/kernel/%s", n);
    int f = open(p, O_WRONLY);
    ssize_t r = write(f, v, strlen(v));
    int e = errno;
    close(f);
    rd(o1, a); rd(o2, b);
    printf("%s <- %s: %zd errno %d, %s %s\n", n, v, r, r < 0 ? e : 0, a, b);
}
#define D(v) w("sched_deadline_period_max_us", v, "sched_deadline_period_min_us", "sched_deadline_period_max_us")
#define M(v) w("sched_deadline_period_min_us", v, "sched_deadline_period_min_us", "sched_deadline_period_max_us")
#define K(v) w("kexec_load_limit_panic", v, "kexec_load_limit_panic", "kexec_load_limit_reboot")
#define R(v) w("kexec_load_limit_reboot", v, "kexec_load_limit_panic", "kexec_load_limit_reboot")
static int put(const char *n, const char *v) {
    char p[96];
    snprintf(p, sizeof p, "/proc/sys/kernel/%s", n);
    int f = open(p, O_WRONLY);
    int ok = write(f, v, strlen(v)) == (ssize_t)strlen(v);
    close(f);
    return ok;
}
static pthread_barrier_t bar;
static int okp[2];
static const char *wn[2], *wv[2];
static void *racer(void *a) {
    int id = (long)a;
    pthread_barrier_wait(&bar);
    okp[id] = put(wn[id], wv[id]);
    pthread_barrier_wait(&bar);
    return 0;
}
// Writes wn[0] = wv[0] and wn[1] = wv[1] at once; 1 if both succeeded.
static int race(void) {
    pthread_t t[2];
    for (long k = 0; k < 2; k++)
        if (pthread_create(&t[k], 0, racer, (void *)k)) {
            printf("pthread_create failed\n");
            exit(1);
        }
    pthread_barrier_wait(&bar);
    pthread_barrier_wait(&bar);
    for (int k = 0; k < 2; k++)
        pthread_join(t[k], 0);
    return okp[0] && okp[1];
}

int main(void) {
    pthread_barrier_init(&bar, 0, 3);
    M("-1"); M("0"); M("99"); M("100"); M("4194304"); M("4194305"); M("2147483647"); M("2147483648"); M("100");
    D("-1"); D("0"); D("99"); D("100"); D("50"); D("4194304"); D("2147483647"); D("2147483648"); D("4194304");
    M("1000"); D("999"); D("1000"); M("1001"); D("4194304"); M("100");
    // (Linux takes no lock over the deadline pair: racing writes of the
    // two can both pass there, so no race is checked for it.)
    int both = 0;
    // From 2000000 down: two writers of the same lower value each round.
    put("kexec_load_limit_reboot", "2000000");
    char v[16];
    wn[0] = wn[1] = "kexec_load_limit_reboot";
    for (int i = 1999999; i > 1996999; i--) {
        snprintf(v, sizeof v, "%d", i);
        wv[0] = wv[1] = v;
        both += race();
    }
    printf("kexec racing writes both succeeded: %d\n", both);
    R("1996999");
    R("1996998");
    K("-2"); K("-1"); K("5"); K("6"); K("-1"); K("3"); K("0"); K("1"); K("2147483647");
    R("10"); R("10"); R("11"); R("9"); R("0"); R("-1");
    printf("TEST PASS syslimits\n");
}
