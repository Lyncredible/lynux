// The console's log level: /proc/sys/kernel/printk* and syslog(2).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/aio_abi.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
#define D "/proc/sys/kernel/"
static char b[300];
static const char *get(const char *f) { int fd = open(f, O_RDONLY), n = read(fd, b, 299); b[n > 0 ? n : 0] = 0, b[strcspn(b, "\n")] = 0, close(fd); return fd < 0 ? "none" : b; }
static int put(const char *f, const char *s) { int fd = open(f, O_WRONLY); if (fd < 0) return -errno; int r = E(write(fd, s, strlen(s))); close(fd); return r; }
static void log_(const char *s) { int fd = open("/dev/kmsg", O_WRONLY); write(fd, s, strlen(s)), close(fd), usleep(30000); }
int main(int c_, char **v_) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (c_ > 1) return puts("  the new program runs"), 0;
    if (fork()) { int st; while (wait(&st) > 0); return 0; }
    prctl(PR_SET_NAME, "probe");
    put(D "printk", "4 4 1 7");
    puts("case: files");
    static const char *f[] = {"printk", "printk_ratelimit", "printk_ratelimit_burst", "printk_delay", "printk_devkmsg", "dmesg_restrict"};
    for (int i = 0; i < 6; i++) { struct stat s; char p[80]; sprintf(p, D "%s", f[i]); int r = E(stat(p, &s)); printf("  %s: %d %o '%s'\n", f[i], r, r ? 0 : s.st_mode & 07777, i == 5 ? "" : get(p)); }
    puts("case: writes to printk");
    static const char *w[] = {"5", "6 3", "7 4 1 7\n", "8 4 1 7 9", "0 4 1 7", "-1 4 1 7", "99 4 1 7", "x", "3 x", "", "4 99 1 7", "4\t4\t1\t7"};
    for (int i = 0; i < 12; i++) { int r = put(D "printk", w[i]); printf("  '%.7s': %d, '%s'\n", w[i], r, get(D "printk")); }
    puts("case: syslog");
    static const int c[][2] = {{-1, 5}, {0, 5}, {1, 5}, {5, 5}, {11, 5}, {12, 5}, {8, 0}, {8, 9}, {8, -1}, {8, 8}, {8, 1}, {8, 5}, {6, 0}, {6, 0}, {7, 0}, {7, 0}, {6, 0}, {8, 3}, {7, 0}};
    for (int i = 0; i < 19; i++) { int r = E(klogctl(c[i][0], b, c[i][1])); printf("  %d, %d: %d, '%s'\n", c[i][0], c[i][1], r, get(D "printk")); }
    put(D "printk", "4 4 3 7");
    for (int i = 1; i < 5; i += 3) { int r = E(klogctl(8, 0, i)); printf("  at least 3, %d: %d, '%s'\n", i, r, get(D "printk")); }
    klogctl(6, 0, 0), printf("  at least 3, off: '%s'\n", get(D "printk")), klogctl(7, 0, 0);
    puts("case: the console");
    put(D "printk_devkmsg", "on\n"), put(D "printk", "4 4 1 7");
    log_("<3>  an error\n"), log_("<4>  a warning\n"), log_("  the default\n");
    put(D "printk", "5 4 1 7"), log_("<4>  a warning, at 5\n"), log_("  the default, at 5\n"), log_("<5>  a notice, at 5\n");
    put(D "printk", "1 4 1 7"), log_("<1>  an alert, at 1\n"), log_("<0>  an emergency, at 1\n");
    put(D "printk", "1 4 1 7");
    puts("case: /dev/kmsg");
    static const char *k[] = {"off", "off\n", "on\n", "ratelimit\n", "maybe\n", "on \n", "offx", "on\n\n", "ON\n", ""};
    for (int i = 0; i < 10; i++) { int r = put(D "printk_devkmsg", k[i]); printf("  devkmsg %d: %d, '%s'\n", i, r, get(D "printk_devkmsg")); }
    static const char *how[] = {"on\n", "ratelimit\n", "off\n"};
    for (int i = 0; i < 3; i++) {
        put(D "printk_devkmsg", "on\n");
        int w = open("/dev/kmsg", O_WRONLY), rd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK), n = 0, m = 0, r = 0;
        lseek(rd, 0, SEEK_END), put(D "printk_devkmsg", how[i]);
        for (int j = 0; j < 30; j++) r += write(w, "mine\n", 5) == 5;
        while ((m = read(rd, b, 299)) > 0) b[m] = 0, n += !!strstr(b, ";mine");
        printf("  %.2s: %d written, %d there", how[i], r, n), close(w);
        while ((m = read(rd, b, 299)) > 0) if (b[m] = 0, strstr(b, "suppressed")) { char *t = strchr(b, ';') + 1; t[strcspn(t, "\n")] = 0; printf(", prefix %d: %s", atoi(b), t); }
        close(rd);
        if (!i) put(D "printk_devkmsg", "on\n");
        printf(", open %d", (w = E(open("/dev/kmsg", O_WRONLY))) < 0 ? w : 0), printf(" %d", (w = E(open("/dev/kmsg", O_RDONLY))) < 0 ? w : 0), printf(" %d\n", (w = E(open("/dev/kmsg", O_RDWR))) < 0 ? w : 0);
    }
    put(D "printk_devkmsg", "on\n"), put(D "printk", "1 6 1 7");
    int rd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK), m;
    lseek(rd, 0, SEEK_END), log_("plain\n"), log_("<3>three\n"), log_("<30>thirty\n");
    while ((m = read(rd, b, 299)) > 0) b[m] = 0, printf("  prefix %d: %s", atoi(b), strchr(b, ';') + 1);
    puts("case: offsets");
    put(D "printk_devkmsg", "off\n");
    static const struct { const char *s; int off; } o[] = {{"ff\n", 1}, {"ff\nx", 1}, {"n\nx", 1}, {"\nab", 2}, {"abcd", 9}, {"x", 9}, {"abc", 9}};
    for (int i = 0; i < 7; i++) { int f = open(D "printk_devkmsg", O_WRONLY), r = E(pwrite(f, o[i].s, strlen(o[i].s), o[i].off)); close(f), printf("  %d: %d, '%s'\n", i, r, get(D "printk_devkmsg")); }
    puts("case: the last use of a file ends in an exec");
    put(D "printk_devkmsg", "ratelimit\n");
    if (!fork()) {
        int w = open("/dev/kmsg", O_WRONLY);
        for (int j = 0; j < 30; j++) write(w, "mine\n", 5);
        aio_context_t x = 0;
        struct iocb q = {.aio_fildes = w, .aio_lio_opcode = IOCB_CMD_POLL, .aio_buf = POLLPRI}, *qs[] = {&q};
        syscall(SYS_io_setup, 4, &x), printf("  submitted %d\n", (int)syscall(SYS_io_submit, x, 1, qs)), close(w);
        execl("/proc/self/exe", "printk", "again", NULL), _exit(1);
    }
    wait(0), usleep(50000), lseek(rd, 0, SEEK_DATA);
    for (m = 0; (m = read(rd, b, 299)) > 0;) if (b[m] = 0, strstr(b, "output lines")) c_ = 7;
    printf("  told of those not kept: %d\n", c_ == 7);
    puts("case: dmesg_restrict");
    for (int v = 1; v >= 0; v--) {
        put(D "dmesg_restrict", v ? "1" : "0");
        if (!fork()) {
            setuid(1000);
            printf("  %d:", v);
            for (int i = 0; i < 11; i++) if (i != 2) { int r = E(klogctl(i, b, i == 8 ? 7 : 20)); printf(" %d", r > 0 ? 1 : r); }
            int f = E(open("/dev/kmsg", O_RDONLY)), g = E(open("/dev/kmsg", O_WRONLY)), h = E(open("/proc/kmsg", O_RDONLY));
            printf(", open %d %d %d, printk %d\n", f < 0 ? f : 0, g < 0 ? g : 0, h < 0 ? h : 0, put(D "printk", "7")), _exit(0);
        }
        wait(0);
    }
    puts("TEST PASS printk");
}
