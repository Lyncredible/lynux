// adjtimex's NTP state, as Linux 7.0's kernel/time/ntp.c: the defaults;
// maxerror growing 500 us a second up to its limit (then STA_UNSYNC);
// ADJ_TIMECONST (+4 in microsecond mode), ADJ_FREQUENCY's round trip,
// STA_RONLY bits; the PLL taking an offset (a 2^-(2+constant) share a
// second) and, on the next offset, the frequency; adjtime going in at
// 500 us a second; leap insertion's state (TIME_INS) and its end when
// STA_INS clears; turning the PLL off; and a clock step clearing it all.
// Readings are taken 0.2 s past a second boundary, so the number of
// seconds between them is fixed.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>

// Sleep until 0.2 s past the next second boundary (n of them).
static void align(int n) {
    for (int i = 0; i < n; i++) {
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        long ns = 1000000000L - t.tv_nsec + 200000000L;
        struct timespec d = {ns / 1000000000L, ns % 1000000000L};
        nanosleep(&d, 0);
    }
}
static int adj(struct timex *t, int modes) {
    t->modes = modes;
    return adjtimex(t);
}
static void show(const char *what) {
    struct timex t = {0};
    int r = adj(&t, 0);
    printf("%s: rc %d offset %ld freq %ld maxerror %ld esterror %ld status %#x constant %ld precision %ld tolerance %ld tick %ld tai %d\n",
           what, r, t.offset, t.freq, t.maxerror, t.esterror, t.status, t.constant, t.precision, t.tolerance, t.tick, t.tai);
}
int main(void) {
    struct timex t;
    show("defaults");
    memset(&t, 0, sizeof t);
    align(1);
    t.maxerror = 1000;
    adj(&t, ADJ_MAXERROR);
    show("maxerror 1000");
    align(2);
    show("2 s later");
    t.maxerror = 15999500;
    t.status = 0;
    adj(&t, ADJ_MAXERROR | ADJ_STATUS);
    show("maxerror near the limit, synchronized");
    align(2);
    show("2 s later");
    t.constant = 3;
    adj(&t, ADJ_TIMECONST);
    show("constant 3 (us)");
    adj(&t, ADJ_NANO);
    t.constant = 3;
    adj(&t, ADJ_TIMECONST);
    show("constant 3 (ns)");
    t.constant = 12;
    adj(&t, ADJ_TIMECONST);
    show("constant 12 (ns)");
    adj(&t, ADJ_MICRO);
    t.constant = 2;
    adj(&t, ADJ_TIMECONST);
    t.freq = (123L << 16) + 4567;
    adj(&t, ADJ_FREQUENCY);
    show("freq 123.07 ppm");
    t.freq = 600L << 16;
    adj(&t, ADJ_FREQUENCY);
    show("freq 600 ppm (clamped)");
    t.freq = 0;
    adj(&t, ADJ_FREQUENCY);
    t.status = STA_NANO | STA_MODE | STA_CLK | STA_FLL;
    adj(&t, ADJ_STATUS);
    show("status with read-only bits");
    // The PLL.
    align(1);
    t.status = STA_PLL;
    adj(&t, ADJ_STATUS);
    t.offset = 1000;
    adj(&t, ADJ_OFFSET);
    show("PLL, offset 1000 us");
    align(1);
    show("1 s later");
    align(2);
    t.offset = 800;
    adj(&t, ADJ_OFFSET);
    show("offset 800 us 3 s after");
    align(3);
    show("3 s later");
    t.status = 0;
    adj(&t, ADJ_STATUS);
    show("PLL off");
    t.freq = 0;
    t.offset = 0;
    adj(&t, ADJ_FREQUENCY);
    // adjtime.
    align(1);
    struct timeval d = {0, 200000}, old;
    adjtime(&d, &old);
    printf("adjtime 200 ms: old %ld\n", old.tv_sec * 1000000 + old.tv_usec);
    align(1);
    adjtime(0, &old);
    printf("1 s later: left %ld\n", old.tv_sec * 1000000 + old.tv_usec);
    align(2);
    adjtime(0, &old);
    printf("2 s later: left %ld\n", old.tv_sec * 1000000 + old.tv_usec);
    d.tv_sec = 0;
    d.tv_usec = -1200;
    adjtime(&d, &old);
    align(1);
    adjtime(0, &old);
    printf("-1200 us, 1 s later: left %ld\n", old.tv_sec * 1000000 + old.tv_usec);
    align(2);
    adjtime(0, &old);
    printf("2 s later: left %ld\n", old.tv_sec * 1000000 + old.tv_usec);
    show("after adjtime");
    // Leap insertion: armed at the next second.
    t.status = STA_INS;
    t.maxerror = 1000;
    adj(&t, ADJ_STATUS | ADJ_MAXERROR);
    show("STA_INS");
    align(1);
    show("1 s later");
    t.status = 0;
    adj(&t, ADJ_STATUS);
    align(1);
    show("STA_INS cleared, 1 s later");
    // A step clears the NTP state.
    t.status = STA_PLL;
    t.maxerror = 5000;
    adj(&t, ADJ_STATUS | ADJ_MAXERROR);
    d.tv_usec = 100000;
    adjtime(&d, &old);
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    now.tv_sec += 10;
    clock_settime(CLOCK_REALTIME, &now);
    adjtime(0, &old);
    printf("after a step: adjtime left %ld\n", old.tv_sec * 1000000 + old.tv_usec);
    show("after a step");
    t.status = STA_UNSYNC;
    adj(&t, ADJ_STATUS);
    show("restored");
    printf("TEST PASS ntpstate\n");
    return 0;
}
