// /proc/timer_list's layout and invariants, and /proc/vmallocinfo's
// access; values differ by hardware and tick mode.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char buf[1 << 20];
static char *lines[20000];

// Read /proc/timer_list into `lines`; their count, or -1.
static int snap(void) {
    int fd = open("/proc/timer_list", O_RDONLY);
    if (fd < 0) {
        printf("open timer_list: errno %d\n", errno);
        return -1;
    }
    size_t len = 0;
    ssize_t n;
    while ((n = read(fd, buf + len, sizeof buf - 1 - len)) > 0)
        len += n;
    close(fd);
    if (n < 0) {
        printf("read timer_list: errno %d\n", errno);
        return -1;
    }
    buf[len] = 0;
    int nl = 0;
    for (char *s = buf; *s && nl < 20000;) {
        char *e = strchr(s, '\n');
        lines[nl++] = s;
        if (!e)
            break;
        *e = 0;
        s = e + 1;
    }
    return nl;
}

// Whether lines[i] is a hrtimer_wakeup timer due 8 to 11 s from now.
static int is_sleeper(int nl, int i) {
    long long s, h, a, b;
    return strstr(lines[i], ", hrtimer_wakeup, S:") && i + 1 < nl &&
           sscanf(lines[i + 1], " # expires at %lld-%lld nsecs [in %lld to %lld nsecs]", &s, &h, &a, &b) == 4 &&
           a > 8000000000ll && a < 11000000000ll;
}

static long long mono(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000ll + t.tv_nsec;
}

static long long real(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t.tv_sec * 1000000000ll + t.tv_nsec;
}

int main(void) {
    int ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    struct stat st;
    stat("/proc/timer_list", &st);
    printf("timer_list: mode %o\n", st.st_mode);
    stat("/proc/vmallocinfo", &st);
    printf("vmallocinfo: mode %o\n", st.st_mode);

    int sync[2];
    if (pipe(sync)) {
        printf("pipe: errno %d\n", errno);
        return 1;
    }
    pid_t c = fork();
    if (c < 0) {
        printf("fork: errno %d\n", errno);
        return 1;
    }
    if (!c) {
        close(sync[0]);
        // Told just before sleeping; the parent still retries.
        if (write(sync[1], "s", 1) != 1)
            _exit(1);
        close(sync[1]);
        struct timespec ts = {10, 0};
        nanosleep(&ts, 0);
        _exit(0);
    }
    close(sync[1]);
    char k;
    if (read(sync[0], &k, 1) != 1) {
        printf("child gone before sleeping\n");
        return 1;
    }
    close(sync[0]);

    // Snapshots until the child's timer shows (up to 5 s).
    long long before = 0, roff = 0;
    int nl = -1, sleeper = 0;
    for (int t = 0; t < 50 && !sleeper; t++) {
        if (t)
            usleep(100000);
        before = mono();
        roff = real() - mono();
        nl = snap();
        if (nl < 0)
            return 1;
        for (int i = 0; i < nl && !sleeper; i++)
            sleeper = is_sleeper(nl, i);
    }
    if (nl < 4) {
        printf("timer_list too short: %d lines\n", nl);
        return 1;
    }
    printf("%s\n%s\n", lines[0], lines[1]);
    long long now = 0;
    sscanf(lines[2], "now at %lld nsecs", &now);
    printf("now plausible: %d\n", now >= before - 1000000 && now <= mono());
    printf("line 4 blank: %d\n", lines[3][0] == 0);

    int cpus = 0, clocks = 0, idx_ok = 1, res_ok = 1, off_ok = 1, ticks = 0, bcast = 0,
        percpu = 0, devs = 0, jiffies = 0;
    char fields[1024] = "";
    int in_fields = 0, base = -1;
    for (int i = 3; i < nl; i++) {
        char *l = lines[i];
        int v;
        long long w;
        if (sscanf(l, "cpu: %d", &v) == 1) {
            cpus++;
            in_fields = 0;
        } else if (sscanf(l, " clock %d:", &v) == 1) {
            clocks++;
            base = v;
        } else if (sscanf(l, "  .index:      %d", &v) == 1) {
            idx_ok &= v == base;
        } else if (!strncmp(l, "  .resolution:", 14)) {
            res_ok &= !strcmp(l, "  .resolution: 1 nsecs");
        } else if (sscanf(l, "  .offset:     %lld nsecs", &w) == 1) {
            // REALTIME and TAI (and their soft bases) are offset by the
            // wall clock; the others (no suspend) by 0.
            if (base % 2)
                off_ok &= llabs(w - roff) < 1000000000ll;
            else
                off_ok &= w == 0;
        } else if (!strncmp(l, "  .expires_next", 15)) {
            in_fields = 1;
        } else if (!strncmp(l, "jiffies: ", 9)) {
            jiffies++;
            in_fields = 0;
        } else if (!strncmp(l, "Tick Device: mode:", 18)) {
            ticks++;
        } else if (!strcmp(l, "Broadcast device")) {
            bcast++;
        } else if (sscanf(l, "Per CPU device: %d", &v) == 1) {
            percpu += v == percpu;
        } else if (!strncmp(l, "Clock Event Device: ", 20)) {
            devs++;
        }
        if (in_fields && cpus == 1 && !strncmp(l, "  .", 3)) {
            char name[64];
            if (sscanf(l, "  .%63[^ :]", name) == 1) {
                strcat(fields, name);
                strcat(fields, " ");
            }
        }
    }
    printf("cpus listed: %d\n", cpus == ncpu);
    printf("clock bases: %d each\n", cpus ? clocks / cpus : -1);
    printf("index, resolution, offsets right: %d %d %d\n", idx_ok, res_ok, off_ok);
    printf("sleeping child listed: %d\n", sleeper);
    printf("cpu 0 fields: %s\n", fields);
    printf("jiffies lines: %d\n", jiffies == ncpu);
    printf("tick devices: %d, broadcast %d, per CPU in order %d, clock event devices %d\n",
           ticks == ncpu + 1, bcast, percpu == ncpu, devs == ncpu + 1);
    kill(c, SIGKILL);
    waitpid(c, 0, 0);

    if (setuid(65534)) {
        printf("setuid: errno %d\n", errno);
        return 1;
    }
    int fd = open("/proc/timer_list", O_RDONLY);
    printf("nobody timer_list: %d errno %d\n", fd, fd < 0 ? errno : 0);
    fd = open("/proc/vmallocinfo", O_RDONLY);
    printf("nobody vmallocinfo: %d errno %d\n", fd, fd < 0 ? errno : 0);
    printf("TEST PASS proctimer\n");
    return 0;
}
