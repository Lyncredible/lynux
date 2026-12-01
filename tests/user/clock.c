// Setting the time: clock_settime, settimeofday (and its timezone),
// adjtimex (read, ADJ_SETOFFSET, status) and adjtime slewing, permissions;
// absolute realtime sleeps and timerfds following clock steps
// (TFD_TIMER_CANCEL_ON_SET); the CMOS RTC through /dev/rtc0.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/rtc.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/timex.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); \
            fails++;                                                              \
        }                                                                         \
    } while (0)

static int64_t now_ns(clockid_t c) {
    struct timespec t;
    clock_gettime(c, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static int set_ns(int64_t ns) {
    struct timespec t = {ns / 1000000000, ns % 1000000000};
    return clock_settime(CLOCK_REALTIME, &t);
}

static int64_t wake_at;
static int64_t woke_after;
static void *sleeper(void *a) {
    (void)a;
    struct timespec t = {wake_at / 1000000000, wake_at % 1000000000};
    int64_t m = now_ns(CLOCK_MONOTONIC);
    clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &t, 0);
    woke_after = now_ns(CLOCK_MONOTONIC) - m;
    return 0;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(60);
    mkdir("/dev", 0755);
    mount("devtmpfs", "/dev", "devtmpfs", 0, 0); // reference Linux only
    // Keep the wall clock honest: restore it from the monotonic clock.
    int64_t base_rt = now_ns(CLOCK_REALTIME), base_mono = now_ns(CLOCK_MONOTONIC);
#define RESTORE() set_ns(base_rt + (now_ns(CLOCK_MONOTONIC) - base_mono))

    // clock_settime / settimeofday.
    struct timespec bad = {1, 1000000000};
    CHECK(clock_settime(CLOCK_REALTIME, &bad) == -1 && errno == EINVAL);
    struct timespec ok = {2000000000, 0};
    CHECK(clock_settime(CLOCK_MONOTONIC, &ok) == -1 && errno == EINVAL);
    struct timespec zero = {0, 0};
    CHECK(clock_settime(CLOCK_REALTIME, &zero) == -1 && errno == EINVAL); // before boot
    int64_t day = 86400LL * 1000000000;
    CHECK(set_ns(base_rt + 1000 * day) == 0);
    int64_t d = now_ns(CLOCK_REALTIME) - (base_rt + 1000 * day);
    CHECK(d >= 0 && d < 1000000000);
    CHECK(time(0) / 86400 == (base_rt + 1000 * day) / 1000000000 / 86400);
    struct timeval tv = {1900000000, 500000};
    CHECK(settimeofday(&tv, 0) == 0);
    struct timeval g;
    struct timezone tz;
    CHECK(gettimeofday(&g, &tz) == 0 && g.tv_sec == 1900000000 && tz.tz_minuteswest == 0);
    struct timezone z = {-60, 0};
    CHECK(settimeofday(0, &z) == 0);
    CHECK(gettimeofday(&g, &tz) == 0 && tz.tz_minuteswest == -60);
    z.tz_minuteswest = 0;
    CHECK(settimeofday(0, &z) == 0);
    tv.tv_usec = 1000000;
    CHECK(settimeofday(&tv, 0) == -1 && errno == EINVAL);
    CHECK(RESTORE() == 0);
    // Unprivileged: EPERM; reading adjtimex is fine.
    pid_t c = fork();
    if (c == 0) {
        if (setuid(1000)) _exit(2);
        struct timex t = {0};
        if (adjtimex(&t) < 0) _exit(3);
        t.modes = ADJ_FREQUENCY;
        if (adjtimex(&t) != -1 || errno != EPERM) _exit(4);
        if (clock_settime(CLOCK_REALTIME, &ok) != -1 || errno != EPERM) _exit(5);
        if (settimeofday(0, &z) != -1 || errno != EPERM) _exit(6);
        _exit(0);
    }
    int ws;
    CHECK(waitpid(c, &ws, 0) == c && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    puts("settime ok");

    // adjtimex.
    struct timex t = {0};
    int st = adjtimex(&t);
    CHECK(st == TIME_ERROR && (t.status & STA_UNSYNC) && t.tick == 10000);
    CHECK(t.tolerance == 32768000 && t.time.tv_sec - time(0) <= 1 && time(0) - t.time.tv_sec <= 1);
    t = (struct timex){.modes = ADJ_SETOFFSET | ADJ_NANO};
    t.time.tv_sec = 5;
    int64_t before = now_ns(CLOCK_REALTIME);
    CHECK(adjtimex(&t) >= 0);
    d = now_ns(CLOCK_REALTIME) - before;
    CHECK(d >= 5000000000LL && d < 6000000000LL);
    CHECK(t.status & STA_NANO);
    t = (struct timex){.modes = ADJ_MICRO};
    CHECK(adjtimex(&t) >= 0 && !(t.status & STA_NANO));
    t = (struct timex){.modes = ADJ_TICK, .tick = 20000};
    CHECK(adjtimex(&t) == -1 && errno == EINVAL);
    t = (struct timex){.modes = ADJ_FREQUENCY, .freq = 1 << 16};
    CHECK(adjtimex(&t) >= 0 && t.freq == 1 << 16);
    t = (struct timex){.modes = ADJ_FREQUENCY, .freq = 0};
    CHECK(adjtimex(&t) >= 0);
    // adjtime(3) slews at 500 ppm.
    struct timeval delta = {0, 300000}, left;
    CHECK(adjtime(&delta, &left) == 0 && left.tv_sec == 0 && left.tv_usec == 0);
    usleep(200000);
    // Linux slews at second boundaries, Lynux per tick: at most 500 us/s.
    CHECK(adjtime(0, &left) == 0 && left.tv_sec == 0 && left.tv_usec <= 300000 &&
          left.tv_usec >= 299000);
    printf("slew left %ld us\n", (long)left.tv_usec);
    delta.tv_usec = 0;
    CHECK(adjtime(&delta, 0) == 0);
    CHECK(RESTORE() == 0);
    puts("adjtimex ok");

    // An absolute realtime sleep wakes when the clock jumps past it.
    wake_at = now_ns(CLOCK_REALTIME) + 10000000000LL;
    pthread_t th;
    pthread_create(&th, 0, sleeper, 0);
    usleep(100000);
    CHECK(set_ns(now_ns(CLOCK_REALTIME) + 20000000000LL) == 0);
    pthread_join(th, 0);
    CHECK(woke_after < 2000000000LL);
    CHECK(RESTORE() == 0);
    // timerfd: absolute realtime timers follow steps; CANCEL_ON_SET.
    int fa = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
    int fc = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
    struct itimerspec its = {{0, 0}, {time(0) + 5, 0}};
    CHECK(timerfd_settime(fa, TFD_TIMER_ABSTIME, &its, 0) == 0);
    its.it_value.tv_sec = time(0) + 3600;
    CHECK(timerfd_settime(fc, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, &its, 0) == 0);
    uint64_t n = 0;
    CHECK(read(fc, &n, 8) == -1 && errno == EAGAIN);
    CHECK(set_ns(now_ns(CLOCK_REALTIME) + 10000000000LL) == 0);
    usleep(20000);
    CHECK(read(fa, &n, 8) == 8 && n == 1);
    CHECK(read(fc, &n, 8) == -1 && errno == ECANCELED);
    CHECK(read(fc, &n, 8) == -1 && errno == EAGAIN); // once
    CHECK(RESTORE() == 0);
    // A periodic one (1s, due in 1s) stepped 5.5s forward: 5 expirations,
    // the next 0.5s away (its phase kept).
    struct itimerspec pi = {{1, 0}, {time(0) + 1, 0}};
    int64_t t0 = now_ns(CLOCK_REALTIME);
    pi.it_value.tv_sec = t0 / 1000000000 + 1;
    pi.it_value.tv_nsec = t0 % 1000000000;
    CHECK(timerfd_settime(fa, TFD_TIMER_ABSTIME, &pi, 0) == 0);
    CHECK(set_ns(t0 + 5500000000LL) == 0);
    usleep(20000);
    CHECK(read(fa, &n, 8) == 8 && n == 5);
    struct itimerspec cur;
    CHECK(timerfd_gettime(fa, &cur) == 0 && cur.it_interval.tv_sec == 1);
    int64_t nleft = cur.it_value.tv_sec * 1000000000LL + cur.it_value.tv_nsec;
    if (nleft < 300000000 || nleft > 500000000) printf("next in %lld ns\n", (long long)nleft);
    CHECK(nleft >= 300000000 && nleft <= 500000000);
    CHECK(RESTORE() == 0);
    close(fa);
    close(fc);
    puts("steps ok");

    // The RTC.
    int r = open("/dev/rtc0", O_RDONLY);
    CHECK(r >= 0);
    CHECK(open("/dev/rtc0", O_RDONLY) == -1 && errno == EBUSY);
    struct rtc_time tm;
    CHECK(ioctl(r, RTC_RD_TIME, &tm) == 0);
    struct tm want;
    time_t now = time(0);
    gmtime_r(&now, &want);
    long diff = (long)(timegm((struct tm *)&tm) - now);
    CHECK(diff >= -3 && diff <= 3);
    struct rtc_time set = {.tm_sec = 5, .tm_min = 4, .tm_hour = 3, .tm_mday = 2, .tm_mon = 0, .tm_year = 130};
    CHECK(ioctl(r, RTC_SET_TIME, &set) == 0);
    CHECK(ioctl(r, RTC_RD_TIME, &tm) == 0);
    CHECK(tm.tm_year == 130 && tm.tm_mon == 0 && tm.tm_mday == 2 && tm.tm_hour == 3 &&
          tm.tm_min == 4 && tm.tm_sec <= 7);
    struct rtc_time bad_tm = set;
    bad_tm.tm_mon = 12;
    CHECK(ioctl(r, RTC_SET_TIME, &bad_tm) == -1 && errno == EINVAL);
    bad_tm = set;
    bad_tm.tm_mday = 30;
    bad_tm.tm_mon = 1; // February 30
    CHECK(ioctl(r, RTC_SET_TIME, &bad_tm) == -1 && errno == EINVAL);
    CHECK(ioctl(r, RTC_UIE_ON, 0) == -1 || ioctl(r, RTC_UIE_OFF, 0) == 0);
    // Put the RTC back.
    now = time(0);
    gmtime_r(&now, &want);
    memcpy(&set, &want, sizeof set);
    CHECK(ioctl(r, RTC_SET_TIME, &set) == 0);
    close(r);
    r = open("/dev/rtc0", O_RDONLY);
    CHECK(r >= 0);
    close(r);
    puts("rtc ok");

    if (!fails) puts("TEST PASS clock");
    return fails != 0;
}
