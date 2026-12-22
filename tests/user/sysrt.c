// kernel.sched_rt_period_us and sched_rt_runtime_us check each other as
// Linux's sched_rt_handler: the runtime fits the period unless unlimited
// (-1), else EINVAL; and the RT bandwidth covers the deadline servers'
// reservations (two of 50 ms a second per CPU), else EBUSY. A refused
// write leaves both values as they were.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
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
int main(void) {
    const char *rv[] = {"-1", "-2", "0", "1", "49999", "50000", "50001", "100000", "999999", "1000000", "1000001", "950000"};
    for (int i = 0; i < 12; i++) w("sched_rt_runtime_us", rv[i]);
    const char *pv[] = {"0", "-1", "1", "949999", "950000", "1000000", "2000000", "9500000", "9500144", "9500145", "100000000", "2147483647", "1000000"};
    for (int i = 0; i < 13; i++) w("sched_rt_period_us", pv[i]);
    w("sched_rt_runtime_us", "-1");
    const char *pv2[] = {"1", "100", "1000", "2147483647", "1000000"};
    for (int i = 0; i < 5; i++) w("sched_rt_period_us", pv2[i]);
    w("sched_rt_runtime_us", "950000");
    printf("TEST PASS sysrt\n");
}
