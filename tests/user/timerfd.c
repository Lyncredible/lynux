// timerfd (one-shot, periodic, absolute, poll/epoll, nonblocking, gettime,
// TFD_IOC_SET_TICKS) and smaller syscalls: preadv2/pwritev2, mlock family,
// getcpu, readahead, sync_file_range.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

// Linux UAPI flags newer than some installed headers.
#ifndef RWF_APPEND
#define RWF_APPEND 0x10
#endif
#ifndef RWF_NOAPPEND
#define RWF_NOAPPEND 0x20
#endif
#ifndef TFD_IOC_SET_TICKS
#define TFD_IOC_SET_TICKS _IOW(0x54, 0, uint64_t)
#endif

static int fails;
#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); \
            fails++;                                                              \
        }                                                                         \
    } while (0)

static int64_t ms_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static struct itimerspec its(long v_ms, long i_ms) {
    struct itimerspec s = {{i_ms / 1000, i_ms % 1000 * 1000000}, {v_ms / 1000, v_ms % 1000 * 1000000}};
    return s;
}

static void t_timerfd(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    CHECK(fd >= 0);
    CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    uint64_t n = 0;
    char lnk[64] = {0}, p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    CHECK(readlink(p, lnk, sizeof lnk) > 0 && strcmp(lnk, "anon_inode:[timerfd]") == 0);
    // Disarmed: gettime zero; nonblocking read EAGAIN.
    struct itimerspec cur;
    CHECK(timerfd_gettime(fd, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    CHECK(read(fd, &n, 8) == -1 && errno == EAGAIN);
    fcntl(fd, F_SETFL, 0);
    CHECK(read(fd, &n, 4) == -1 && errno == EINVAL);
    CHECK(write(fd, &n, 8) == -1 && errno == EINVAL);
    // One-shot 100 ms: a blocking read returns 1 after about that.
    struct itimerspec s = its(100, 0), old;
    int64_t t0 = ms_now();
    CHECK(timerfd_settime(fd, 0, &s, 0) == 0);
    CHECK(timerfd_gettime(fd, &cur) == 0 && cur.it_value.tv_nsec > 0 && cur.it_value.tv_nsec <= 100000000);
    CHECK(read(fd, &n, 8) == 8 && n == 1);
    int64_t dt = ms_now() - t0;
    CHECK(dt >= 95 && dt < 400);
    CHECK(timerfd_gettime(fd, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0);
    // Periodic 20 ms: missed periods are counted.
    s = its(20, 20);
    CHECK(timerfd_settime(fd, 0, &s, &old) == 0 && old.it_value.tv_nsec == 0);
    usleep(110000);
    CHECK(read(fd, &n, 8) == 8 && n >= 4 && n <= 6);
    // poll and epoll see expiry.
    struct pollfd pf = {fd, POLLIN, 0};
    CHECK(poll(&pf, 1, 1000) == 1 && (pf.revents & POLLIN));
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u32 = 7}, out;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    CHECK(read(fd, &n, 8) == 8);
    CHECK(epoll_wait(ep, &out, 1, 1000) == 1 && out.data.u32 == 7);
    // Re-arming discards unread expirations; old value reported.
    s = its(0, 0);
    CHECK(timerfd_settime(fd, 0, &s, &old) == 0 && old.it_interval.tv_nsec == 20000000);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    CHECK(read(fd, &n, 8) == -1 && errno == EAGAIN);
    CHECK(epoll_wait(ep, &out, 1, 50) == 0);
    // Absolute deadline on CLOCK_REALTIME.
    int rf = timerfd_create(CLOCK_REALTIME, 0);
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    s.it_interval = (struct timespec){0, 0};
    s.it_value = now;
    s.it_value.tv_nsec += 50000000;
    if (s.it_value.tv_nsec >= 1000000000) s.it_value.tv_sec++, s.it_value.tv_nsec -= 1000000000;
    t0 = ms_now();
    CHECK(timerfd_settime(rf, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, &s, 0) == 0);
    CHECK(read(rf, &n, 8) == 8 && n == 1);
    dt = ms_now() - t0;
    CHECK(dt >= 40 && dt < 300);
    // An absolute time in the past fires at once.
    s.it_value = (struct timespec){1, 0};
    CHECK(timerfd_settime(rf, TFD_TIMER_ABSTIME, &s, 0) == 0);
    CHECK(read(rf, &n, 8) == 8 && n == 1);
    // A periodic absolute timer whose first expiry is 1 s past: the missed
    // periods count from it, keeping its phase.
    int mf = timerfd_create(CLOCK_MONOTONIC, 0);
    // (Times are never negative: wait for an uptime above 1 s.)
    while (clock_gettime(CLOCK_MONOTONIC, &now), now.tv_sec < 2) usleep(100000);
    s.it_value = now;
    s.it_value.tv_sec -= 1;
    s.it_interval = (struct timespec){0, 100000000};
    CHECK(timerfd_settime(mf, TFD_TIMER_ABSTIME, &s, 0) == 0);
    CHECK(read(mf, &n, 8) == 8 && n >= 10 && n <= 12);
    CHECK(timerfd_gettime(mf, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec > 0 &&
          cur.it_value.tv_nsec <= 100000000 && cur.it_interval.tv_nsec == 100000000);
    t0 = ms_now();
    CHECK(read(mf, &n, 8) == 8 && n == 1 && ms_now() - t0 <= 150);
    close(mf);
    // TFD_IOC_SET_TICKS.
    n = 5;
    CHECK(ioctl(fd, TFD_IOC_SET_TICKS, &n) == 0);
    CHECK(read(fd, &n, 8) == 8 && n == 5);
    // Errors.
    CHECK(timerfd_create(CLOCK_PROCESS_CPUTIME_ID, 0) == -1 && errno == EINVAL);
    CHECK(timerfd_create(CLOCK_MONOTONIC, 0x1234) == -1 && errno == EINVAL);
    CHECK(timerfd_settime(fd, 0x10, &s, 0) == -1 && errno == EINVAL);
    CHECK(timerfd_settime(0, 0, &s, 0) == -1 && errno == EINVAL);
    CHECK(timerfd_gettime(999, &cur) == -1 && errno == EBADF);
    s = its(0, 0);
    s.it_value.tv_nsec = 1000000000;
    CHECK(timerfd_settime(fd, 0, &s, 0) == -1 && errno == EINVAL);
    close(fd), close(rf), close(ep);
    puts("timerfd ok");
}

static void t_misc(void) {
    // preadv2/pwritev2.
    int fd = open("/tmp/rw", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(write(fd, "0123456789", 10) == 10);
    char a[4] = {0}, b[4] = {0};
    struct iovec iv[2] = {{a, 3}, {b, 3}};
    CHECK(preadv2(fd, iv, 2, 2, 0) == 6 && memcmp(a, "234", 3) == 0 && memcmp(b, "567", 3) == 0);
    CHECK(lseek(fd, 0, SEEK_CUR) == 10);
    lseek(fd, 1, SEEK_SET);
    CHECK(preadv2(fd, iv, 1, -1, 0) == 3 && memcmp(a, "123", 3) == 0);
    CHECK(lseek(fd, 0, SEEK_CUR) == 4);
    CHECK(preadv2(fd, iv, 1, 0, 0x1000) == -1 && errno == EOPNOTSUPP);
    struct iovec w = {"ab", 2};
    CHECK(pwritev2(fd, &w, 1, 0, RWF_DSYNC) == 2);
    CHECK(pwritev2(fd, &w, 1, 0, RWF_APPEND) == 2);
    char all[16] = {0};
    CHECK(pread(fd, all, sizeof all, 0) == 12 && memcmp(all, "ab23456789ab", 12) == 0);
    CHECK(lseek(fd, 0, SEEK_CUR) == 4);
    // RWF_APPEND with offset -1: at the end, and the position follows.
    lseek(fd, 2, SEEK_SET);
    struct iovec xy = {"XY", 2};
    CHECK(pwritev2(fd, &xy, 1, -1, RWF_APPEND) == 2);
    CHECK(lseek(fd, 0, SEEK_CUR) == 14);
    CHECK(pread(fd, all, sizeof all, 0) == 14 && memcmp(all, "ab23456789abXY", 14) == 0);
    // O_APPEND: positional writes still append, position unchanged, unless
    // RWF_NOAPPEND.
    int ap = open("/tmp/ap", O_RDWR | O_CREAT | O_TRUNC | O_APPEND, 0644);
    CHECK(write(ap, "0123456789", 10) == 10);
    lseek(ap, 2, SEEK_SET);
    CHECK(pwritev2(ap, &xy, 1, 0, 0) == 2);
    CHECK(lseek(ap, 0, SEEK_CUR) == 2);
    CHECK(pread(ap, all, sizeof all, 0) == 12 && memcmp(all, "0123456789XY", 12) == 0);
    CHECK(pwrite(ap, "P", 1, 0) == 1 && pwritev(ap, &xy, 1, 0) == 2);
    CHECK(pread(ap, all, sizeof all, 0) == 15 && memcmp(all, "0123456789XYPXY", 15) == 0);
    CHECK(pwritev2(ap, &xy, 1, 0, RWF_NOAPPEND) == 2);
    CHECK(pread(ap, all, sizeof all, 0) == 15 && memcmp(all, "XY23456789XYPXY", 15) == 0);
    CHECK(lseek(ap, 0, SEEK_CUR) == 2);
    CHECK(pwritev2(ap, &xy, 1, -1, RWF_NOAPPEND) == 2 && lseek(ap, 0, SEEK_CUR) == 4);
    CHECK(pread(ap, all, 4, 0) == 4 && memcmp(all, "XYXY", 4) == 0);
    close(ap);
    // A read-only descriptor cannot write, positional or not.
    int ro = open("/tmp/rw", O_RDONLY);
    CHECK(pwritev2(ro, &w, 1, 0, 0) == -1 && errno == EBADF);
    CHECK(pwritev2(ro, &w, 1, -1, RWF_APPEND) == -1 && errno == EBADF);
    CHECK(pwritev(ro, &w, 1, 0) == -1 && errno == EBADF);
    CHECK(pread(ro, all, sizeof all, 0) == 14 && memcmp(all, "ab23456789abXY", 14) == 0);
    close(ro);
    // readahead, sync_file_range.
    CHECK(readahead(fd, 0, 4096) == 0);
    int pp[2];
    CHECK(pipe(pp) == 0);
    CHECK(readahead(pp[0], 0, 10) == -1 && errno == EINVAL);
    CHECK(sync_file_range(fd, 0, 0, SYNC_FILE_RANGE_WRITE) == 0);
    CHECK(sync_file_range(fd, 0, 0, 8) == -1 && errno == EINVAL);
    CHECK(sync_file_range(fd, -1, 0, 0) == -1 && errno == EINVAL);
    CHECK(sync_file_range(pp[0], 0, 0, 0) == -1 && errno == ESPIPE);
    close(fd);
    // mlock family: populates; holes are ENOMEM.
    size_t pg = 4096;
    char *m = mmap(0, 4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char v[4];
    CHECK(mlock(m + 10, 2 * pg) == 0);
    CHECK(mincore(m, 4 * pg, v) == 0 && (v[0] & 1) && (v[1] & 1) && (v[2] & 1) && !(v[3] & 1));
    CHECK(munlock(m, 4 * pg) == 0);
    CHECK(mlock2(m, pg, MLOCK_ONFAULT) == 0);
    CHECK(mlock2(m, pg, 2) == -1 && errno == EINVAL);
    munmap(m + pg, pg);
    CHECK(mlock(m, 3 * pg) == -1 && errno == ENOMEM);
    CHECK(munlock(m, 3 * pg) == -1 && errno == ENOMEM);
    CHECK(mlockall(MCL_CURRENT | MCL_FUTURE) == 0 && munlockall() == 0);
    CHECK(mlockall(0) == -1 && errno == EINVAL);
    CHECK(mlockall(MCL_ONFAULT) == -1 && errno == EINVAL);
    // getcpu.
    unsigned cpu = 99, node = 99;
    CHECK(getcpu(&cpu, &node) == 0 && cpu < 64 && node == 0);
    CHECK(sched_getcpu() == (int)cpu);
    puts("misc ok");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    t_timerfd();
    t_misc();
    if (!fails) puts("TEST PASS timerfd");
    return fails != 0;
}
