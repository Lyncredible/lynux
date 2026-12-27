// syslog(2) (dmesg), membarrier, landlock (disabled or present), /proc/vmstat.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)

// Make the kernel log a line: /dev/kmsg on Linux; on Lynux (no
// /dev/kmsg), with syscall tracing on, an unimplemented syscall.
static void klog_line(void) {
    int fd = open("/dev/kmsg", O_WRONLY);
    if (fd < 0 && errno == ENOENT && mknod("/dev/kmsg", S_IFCHR | 0644, makedev(1, 11)) == 0) {
        fd = open("/dev/kmsg", O_WRONLY);
        if (fd < 0) unlink("/dev/kmsg"); // no such device here
    }
    if (fd >= 0) {
        write(fd, "klog test\n", 10);
        close(fd);
    } else {
        syscall(500);
    }
}

static void on_alarm(int s) { (void)s; }

// Consume every unread byte with SYSLOG_ACTION_READ.
static void drain(void) {
    char b[4096];
    int u;
    while ((u = klogctl(9, 0, 0)) > 0)
        klogctl(2, b, u < (int)sizeof b ? u : (int)sizeof b);
}

// Read kmsg records from `fd` until one whose text is `text`; its
// priority, or -1 (none before EAGAIN).
static int find_record(int fd, const char *text) {
    char r[2048];
    long last = -1;
    for (;;) {
        int n = read(fd, r, sizeof r - 1);
        if (n < 0 && errno == EPIPE) continue;
        if (n <= 0) return -1;
        r[n] = 0;
        unsigned pri;
        long seq;
        unsigned long long us;
        int off = 0;
        if (sscanf(r, "%u,%ld,%llu,%*[^;];%n", &pri, &seq, &us, &off) < 3 || off == 0 ||
            r[n - 1] != '\n' || (last >= 0 && seq != last + 1))
            return -2;
        last = seq;
        r[n - 1] = 0;
        if (strcmp(r + off, text) == 0) return pri;
    }
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    // Removed and unknown syscalls: ENOSYS, and nothing logged.
    drain();
    long r1 = syscall(134), r2 = syscall(471), r3 = syscall(1000);
    CHECK(r1 == -1 && r2 == -1 && r3 == -1 && errno == ENOSYS);
    CHECK(klogctl(9, 0, 0) == 0);
    // The log: its size, then every line as "<level>[secs.usecs] text".
    int size = klogctl(10, 0, 0);
    CHECK(size >= 4096);
    char *b = malloc(size);
    int n = klogctl(3, b, size);
    CHECK(n > 0 && n <= size);
    int lines = 0, good = 0;
    for (char *p = b; p < b + n;) {
        char *e = memchr(p, '\n', b + n - p);
        if (!e) break;
        unsigned lvl;
        double t;
        lines++;
        if (sscanf(p, "<%u>[%lf]", &lvl, &t) == 2) good++;
        p = e + 1;
    }
    CHECK(lines > 0 && good == lines);
    // A short read ends on a line boundary.
    char small[200];
    n = klogctl(3, small, sizeof small);
    CHECK(n > 0 && n <= (int)sizeof small && small[0] == '<');
    CHECK(klogctl(9, 0, 0) >= 0);                 // SIZE_UNREAD
    CHECK(klogctl(3, 0, 10) == -1 && errno == EINVAL);
    CHECK(klogctl(99, 0, 0) == -1 && errno == EINVAL);
    // READ blocks while nothing is unread, and wakes on a new line.
    drain();
    CHECK(klogctl(9, 0, 0) == 0);
    int pp[2];
    CHECK(pipe(pp) == 0);
    pid_t rd = fork();
    if (rd == 0) {
        char buf[512];
        int m = klogctl(2, buf, sizeof buf);
        write(pp[1], &m, sizeof m);
        _exit(0);
    }
    close(pp[1]);
    struct pollfd pf = {pp[0], POLLIN, 0};
    CHECK(poll(&pf, 1, 500) == 0); // still blocked
    klog_line();
    int got = 0;
    CHECK(poll(&pf, 1, 3000) == 1 && read(pp[0], &got, sizeof got) == sizeof got && got > 0);
    close(pp[0]);
    waitpid(rd, 0, 0);
    // A signal interrupts it (no SA_RESTART: EINTR).
    drain();
    pid_t in = fork();
    if (in == 0) {
        struct sigaction sa = {.sa_handler = on_alarm};
        sigaction(SIGALRM, &sa, 0);
        alarm(1);
        char buf[64];
        _exit(klogctl(2, buf, sizeof buf) == -1 && errno == EINTR ? 0 : 1);
    }
    int ist;
    CHECK(waitpid(in, &ist, 0) == in && WIFEXITED(ist) && WEXITSTATUS(ist) == 0);
    // CLEAR (5) and READ_CLEAR (4) hide old lines from READ_ALL (3) but
    // keep them unread for READ (2).
    drain();
    klog_line();
    int u = klogctl(9, 0, 0);
    CHECK(u > 0);
    CHECK(klogctl(5, 0, 0) == 0);
    CHECK(klogctl(9, 0, 0) == u);
    CHECK(klogctl(3, b, size) == 0);
    klog_line();
    int u2 = klogctl(9, 0, 0);
    CHECK(u2 > u);
    CHECK(klogctl(4, b, size) == u2 - u); // the line since the clear
    CHECK(klogctl(3, b, size) == 0);
    CHECK(klogctl(9, 0, 0) == u2);
    CHECK(klogctl(2, b, size) == u2);
    CHECK(klogctl(9, 0, 0) == 0);

    // Unprivileged: refused (dmesg_restrict).
    FILE *r = fopen("/proc/sys/kernel/dmesg_restrict", "w");
    if (r) {
        fputs("1\n", r);
        fclose(r);
    }
    pid_t k = fork();
    if (k == 0) {
        if (setuid(65534) != 0) _exit(2);
        _exit(klogctl(3, small, sizeof small) == -1 && errno == EPERM ? 0 : 1);
    }
    int st;
    CHECK(waitpid(k, &st, 0) == k && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // membarrier: QUERY lists GLOBAL and PRIVATE_EXPEDITED; they work.
    long q = syscall(SYS_membarrier, 0, 0, 0);
    CHECK(q > 0 && (q & 1) && (q & 8) && (q & 16));
    CHECK(syscall(SYS_membarrier, 1, 0, 0) == 0);
    CHECK(syscall(SYS_membarrier, 16, 0, 0) == 0 && syscall(SYS_membarrier, 8, 0, 0) == 0);
    CHECK(syscall(SYS_membarrier, 3, 0, 0) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_membarrier, 0, 1, 0) == -1 && errno == EINVAL);

    // landlock: an ABI version, or EOPNOTSUPP when not enabled (Lynux).
    long abi = syscall(444, 0, 0, 1);
    CHECK(abi >= 1 || (abi == -1 && errno == EOPNOTSUPP));

    // /proc/vmstat has the free page count.
    FILE *f = fopen("/proc/vmstat", "r");
    char line[128];
    long freep = -1;
    while (f && fgets(line, sizeof line, f))
        sscanf(line, "nr_free_pages %ld", &freep);
    if (f) fclose(f);
    CHECK(freep > 0);
    // /dev/kmsg: one record per read, consecutive sequence numbers.
    int km = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    CHECK(km >= 0);
    // It writes more than the limit on each open file lets through.
    int pd = open("/proc/sys/kernel/printk_devkmsg", O_WRONLY);
    CHECK(write(pd, "on\n", 3) == 3 && close(pd) == 0);
    int kw = open("/dev/kmsg", O_WRONLY);
    CHECK(kw >= 0 && write(kw, "<5>kmsg-marker\n", 15) == 15);
    CHECK(find_record(km, "kmsg-marker") == (1 << 3 | 5)); // user.notice
    while (read(km, b, size) > 0) {
    }
    CHECK(errno == EAGAIN);
    struct pollfd kp = {km, POLLIN, 0};
    CHECK(poll(&kp, 1, 0) == 0);
    CHECK(write(kw, "kmsg-default\n", 13) == 13);
    CHECK(poll(&kp, 1, 3000) == 1 && (kp.revents & POLLIN));
    CHECK(find_record(km, "kmsg-default") == (1 << 3 | 4)); // user.warning
    // Too small a buffer: EINVAL, and (as Linux) the record is consumed.
    CHECK(write(kw, "<6>kmsg-small\n", 14) == 14);
    CHECK(poll(&kp, 1, 3000) == 1);
    char tiny[4];
    CHECK(read(km, tiny, sizeof tiny) == -1 && errno == EINVAL);
    CHECK(read(km, b, size) == -1 && errno == EAGAIN);
    // Seeking: start, end, and after the last CLEAR.
    CHECK(lseek(km, 0, SEEK_SET) == 0 && read(km, b, size) > 0);
    CHECK(lseek(km, 0, SEEK_END) == 0);
    CHECK(read(km, b, size) == -1 && errno == EAGAIN);
    CHECK(lseek(km, 1, SEEK_SET) == -1 && errno == ESPIPE);
    CHECK(klogctl(5, 0, 0) == 0);
    CHECK(write(kw, "<6>after-clear\n", 15) == 15);
    CHECK(lseek(km, 0, SEEK_DATA) == 0);
    CHECK(find_record(km, "after-clear") == (1 << 3 | 6));
    // Records keep their bytes; reads escape them once (\xNN for
    // non-printables and backslash).
    static const struct {
        const char *in, *out;
    } esc[] = {
        {"<6>a\nb\n", "a\\x0ab"},
        {"<6>back\\slash\n", "back\\x5cslash"},
        {"<6>t\tbel\a\n", "t\\x09bel\\x07"},
        {"<6>bad\xff\xc3utf\n", "bad\\xff\\xc3utf"},
        {"<6>nul\0gone\n", "nul"},
    };
    for (unsigned i = 0; i < sizeof esc / sizeof *esc; i++) {
        size_t n = strlen(esc[i].in);
        if (i == 4) n = 12; // past the NUL
        CHECK(lseek(km, 0, SEEK_END) == 0);
        CHECK(write(kw, esc[i].in, n) == (ssize_t)n);
        // Linux keeps "nul" (no newline left) open until the next record.
        if (i == 4) CHECK(write(kw, "<6>flush\n", 9) == 9);
        CHECK(poll(&kp, 1, 3000) == 1);
        int r = find_record(km, esc[i].out);
        if (r != (1 << 3 | 6)) printf("escape case %u: %d\n", i, r);
        CHECK(r == (1 << 3 | 6));
    }
    // A reader blocked on a shared O_RDWR file (dup) holds nothing the
    // others need: writes, lseek and reads on the same file go on.
    int rw = open("/dev/kmsg", O_RDWR);
    CHECK(rw >= 0 && lseek(rw, 0, SEEK_END) == 0);
    int rw2 = dup(rw);
    pid_t kr = fork();
    if (kr == 0) {
        char rb[512];
        int n = read(rw, rb, sizeof rb - 1); // blocks
        if (n <= 0) _exit(1);
        rb[n] = 0;
        _exit(strstr(rb, ";kmsg-unblock\n") ? 0 : 2);
    }
    usleep(200000);
    CHECK(lseek(rw2, 0, SEEK_END) == 0);
    struct pollfd rp = {rw2, POLLIN, 0};
    CHECK(poll(&rp, 1, 0) == 0);
    CHECK(write(rw2, "<6>kmsg-unblock\n", 16) == 16);
    CHECK(waitpid(kr, &st, 0) == kr && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    // Positional I/O works and ignores the offset, as Linux; only the
    // supported seeks move the cursor.
    CHECK(pwrite(rw, "<6>kmsg-pwrite\n", 15, 12345) == 15);
    int pn = pread(rw2, b, size, 777);
    CHECK(pn > 0 && memmem(b, pn, ";kmsg-pwrite\n", 13));
    CHECK(lseek(rw, 0, SEEK_CUR) == -1 && errno == EINVAL);
    CHECK(lseek(rw, 0, SEEK_SET) == 0 && read(rw2, b, size) > 0);
    close(rw);
    close(rw2);
    // Unprivileged readers are refused (dmesg_restrict).
    pid_t ku = fork();
    if (ku == 0) {
        if (setuid(65534) != 0) _exit(2);
        _exit(open("/dev/kmsg", O_RDONLY) == -1 && errno == EPERM ? 0 : 1);
    }
    CHECK(waitpid(ku, &st, 0) == ku && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    // Overtaken by the ring (Lynux's is 64 KiB): EPIPE once, then records.
    struct utsname un;
    uname(&un);
    if (strstr(un.release, "lynux")) {
        CHECK(lseek(km, 0, SEEK_SET) == 0);
        char line[200];
        memset(line, 'k', sizeof line);
        for (int i = 0; i < 400; i++) write(kw, line, sizeof line);
        CHECK(read(km, b, size) == -1 && errno == EPIPE);
        CHECK(read(km, b, size) > 0);
    }
    close(kw);
    close(km);

    if (fails == 0) printf("TEST PASS klog\n");
    return fails != 0;
}
