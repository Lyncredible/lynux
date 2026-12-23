// adjtimex validation, as Linux 7.0's timekeeping_validate_timex: an
// ADJ_FREQUENCY beyond LLONG_MAX / PPM_SCALE is EINVAL (and nothing else
// in the call applies); ADJ_SETOFFSET's fraction is ns only with ADJ_NANO
// in modes, not with STA_NANO already set; STA_PPSFREQ / STA_PPSTIME
// (no PPS signal, kernel without PPS) don't make the result TIME_ERROR.
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/timex.h>
#include <time.h>

#define PPM_SCALE (1000LL << 16)
static int adj(struct timex *t, int modes) {
    t->modes = modes;
    errno = 0;
    return adjtimex(t);
}
static long long rt(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}
static void get(const char *what) {
    struct timex t = {0};
    int r = adj(&t, 0);
    printf("%s: rc %d freq %ld maxerror %ld status %#x\n", what, r, t.freq, t.maxerror, t.status);
}
// ADJ_SETOFFSET by (sec, frac) with extra modes; prints the result and
// how far CLOCK_REALTIME moved, in ms.
static void setoff(const char *what, int modes, long frac) {
    struct timex t = {0};
    t.time.tv_sec = 0;
    t.time.tv_usec = frac;
    long long a = rt();
    int r = adj(&t, ADJ_SETOFFSET | modes);
    long long d = rt() - a;
    printf("%s: %d errno %d moved %lld ms\n", what, r < 0 ? -1 : 0, r < 0 ? errno : 0, (d + 50000000LL) / 100000000LL * 100);
}
int main(void) {
    struct timex t = {0};
    t.freq = LLONG_MAX / PPM_SCALE + 1;
    t.maxerror = 1234;
    int r = adj(&t, ADJ_FREQUENCY | ADJ_MAXERROR);
    printf("freq LLONG_MAX/PPM_SCALE+1 with maxerror: %d errno %d\n", r, errno);
    get("after");
    t.freq = LLONG_MIN / PPM_SCALE - 1;
    r = adj(&t, ADJ_FREQUENCY);
    printf("freq LLONG_MIN/PPM_SCALE-1: %d errno %d\n", r, errno);
    t.freq = LLONG_MAX / PPM_SCALE;
    r = adj(&t, ADJ_FREQUENCY);
    printf("freq LLONG_MAX/PPM_SCALE: %d errno %d\n", r < 0 ? -1 : 0, errno);
    get("after");
    t.freq = LLONG_MIN / PPM_SCALE;
    adj(&t, ADJ_FREQUENCY);
    get("freq LLONG_MIN/PPM_SCALE");
    t.freq = 0;
    adj(&t, ADJ_FREQUENCY);
    // ADJ_SETOFFSET's units.
    adj(&t, ADJ_NANO);
    get("ADJ_NANO");
    setoff("STA_NANO, frac 1500000 (us)", 0, 1500000);
    setoff("STA_NANO, frac 500000 (us)", 0, 500000);
    setoff("STA_NANO, ADJ_NANO frac 500000000", ADJ_NANO, 500000000);
    setoff("STA_NANO, ADJ_NANO frac 1000000000", ADJ_NANO, 1000000000);
    adj(&t, ADJ_MICRO);
    setoff("ADJ_NANO frac 500000000 in us mode", ADJ_NANO, 500000000);
    get("after");
    adj(&t, ADJ_MICRO);
    setoff("frac -1", 0, -1);
    t.maxerror = 777;
    t.time.tv_sec = 0;
    t.time.tv_usec = 1000000;
    r = adj(&t, ADJ_SETOFFSET | ADJ_MAXERROR);
    printf("bad setoffset with maxerror: %d errno %d\n", r, errno);
    get("after");
    // PPS bits on a kernel without PPS.
    t.status = STA_PPSFREQ;
    adj(&t, ADJ_STATUS);
    get("STA_PPSFREQ");
    t.status = STA_PPSTIME;
    adj(&t, ADJ_STATUS);
    get("STA_PPSTIME");
    t.status = STA_UNSYNC;
    adj(&t, ADJ_STATUS);
    get("restored");
    printf("TEST PASS ntpvalid\n");
    return 0;
}
