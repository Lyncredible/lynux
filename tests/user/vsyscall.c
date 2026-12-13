#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
static sigjmp_buf jb;
static volatile int sig, code;
static void *volatile addr;
static void h(int s, siginfo_t *si, void *u) { sig = s; code = si->si_code; addr = si->si_addr; siglongjmp(jb, 1); }
static void attempt(const char *what, void (*f)(void)) {
    sig = 0;
    if (!sigsetjmp(jb, 1))
        f();
    printf("%s: sig %d code %d addr %p\n", what, sig, sig ? code : 0, sig ? addr : 0);
}
static void rd(void) { (void)*(volatile char *)0xffffffffff600000; }
static void wr(void) { *(volatile char *)0xffffffffff600000 = 1; }
static void mid(void) { ((void (*)(void))0xffffffffff600100)(); }
static void badptr(void) { ((long (*)(void *, void *))0xffffffffff600000)((void *)8, 0); }
int main(void) {
    printf("first\n");
    struct sigaction sa = {0};
    sa.sa_sigaction = h;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, 0);
    time_t t0 = time(0), t1 = 0;
    long r = ((long (*)(time_t *))0xffffffffff600400)(&t1);
    printf("vtime: ok %d same %d\n", r >= t0 && r <= t0 + 2, r == t1);
    struct timeval tv = {0};
    r = ((long (*)(struct timeval *, void *))0xffffffffff600000)(&tv, 0);
    printf("vgettimeofday: %ld sane %d\n", r, tv.tv_sec >= t0 && tv.tv_sec <= t0 + 2);
    unsigned cpu = 99, node = 99;
    r = ((long (*)(unsigned *, unsigned *, void *))0xffffffffff600800)(&cpu, &node, 0);
    printf("vgetcpu: %ld cpu %d node %u\n", r, cpu < 64, node);
    attempt("read", rd);
    attempt("write", wr);
    attempt("call middle", mid);
    attempt("bad pointer", badptr);
    char buf[65536];
    int fd = open("/proc/self/smaps", O_RDONLY), n = 0, k;
    while ((k = read(fd, buf + n, sizeof buf - 1 - n)) > 0) n += k;
    buf[n] = 0;
    char *v = strstr(buf, "ffffffffff600000");
    printf("smaps:\n%s", v ? v : "none\n");
    printf("TEST PASS vsyscall\n");
    return 0;
}
