// arch_prctl(2) beyond FS/GS: CPUID faulting (inherited by fork, reset by
// exec), XSAVE feature permissions, vDSO mapping, shadow-stack options.
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static long ap(int code, unsigned long a) { return syscall(SYS_arch_prctl, code, a); }
static void t(const char *n, int code, unsigned long a) {
    errno = 0;
    long r = ap(code, a);
    int e = r < 0 ? errno : 0;
    printf("%-24s %#x -> %ld errno %d\n", n, code, r, e);
}

static sigjmp_buf jb;
static volatile int sigs, sicode;
static void segv(int s, siginfo_t *si, void *c) {
    (void)s, (void)c;
    sigs++;
    sicode = si->si_code;
    siglongjmp(jb, 1);
}
static int cpuid_traps(void) {
    sigs = 0;
    if (!sigsetjmp(jb, 1)) {
        unsigned a = 0, b, c = 0, d;
        __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    }
    return sigs;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1) {
        printf("after exec: GET_CPUID %ld\n", ap(0x1011, 0));
        errno = 0;
        long r = ap(0x5004, 1);
        int e = errno;
        printf("after exec: unlock %ld errno %d\n", r, e);
        return 0;
    }
    struct sigaction sa = {.sa_sigaction = segv, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, NULL);
    t("GET_CPUID", 0x1011, 0);
    printf("cpuid traps %d\n", cpuid_traps());
    t("SET_CPUID 0", 0x1012, 0);
    t("GET_CPUID", 0x1011, 0);
    int n = cpuid_traps();
    printf("cpuid traps %d code %d\n", n, sicode);
    pid_t c = fork();
    if (!c) {
        printf("child: GET_CPUID %ld traps %d\n", ap(0x1011, 0), cpuid_traps());
        execl("/proc/self/exe", "archprctl", "x", (char *)NULL);
        _exit(1);
    }
    waitpid(c, NULL, 0);
    t("SET_CPUID 1", 0x1012, 1);
    t("GET_CPUID", 0x1011, 0);
    printf("cpuid traps %d\n", cpuid_traps());

    uint64_t xcr0;
    unsigned lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    xcr0 = (uint64_t)hi << 32 | lo;
    uint64_t v = 0x5555;
    t("GET_XCOMP_SUPP", 0x1021, (unsigned long)&v);
    printf("  supp == xcr0: %d\n", v == xcr0);
    v = 0;
    t("GET_XCOMP_PERM", 0x1022, (unsigned long)&v);
    printf("  perm == xcr0 - dynamic: %d\n", v == (xcr0 & ~(1ULL << 18)));
    v = 0;
    t("GET_XCOMP_GUEST_PERM", 0x1024, (unsigned long)&v);
    printf("  guest perm == perm: %d\n", v == (xcr0 & ~(1ULL << 18)));
    t("GET_XCOMP_SUPP null", 0x1021, 0);
    t("REQ_XCOMP_PERM 1", 0x1023, 1);
    t("REQ_XCOMP_PERM 99", 0x1023, 99);
    t("REQ_XCOMP_GUEST_PERM 99", 0x1025, 99);
    t("MAP_VDSO_X32", 0x2001, 0x10000000);
    t("MAP_VDSO_32", 0x2002, 0x10000000);
    t("MAP_VDSO_64", 0x2003, 0x10000000);
    t("CET_STATUS", 0x3001, (unsigned long)&v);

    v = 7;
    t("SHSTK_STATUS", 0x5005, (unsigned long)&v);
    printf("  status %llu\n", (unsigned long long)v);
    t("SHSTK_STATUS null", 0x5005, 0);
    t("SHSTK_ENABLE 0", 0x5001, 0);
    t("SHSTK_ENABLE 1", 0x5001, 1);
    t("SHSTK_ENABLE 2", 0x5001, 2);
    t("SHSTK_ENABLE 3", 0x5001, 3);
    t("SHSTK_ENABLE 4", 0x5001, 4);
    t("SHSTK_DISABLE 1", 0x5002, 1);
    t("SHSTK_DISABLE 4", 0x5002, 4);
    t("SHSTK_UNLOCK 1", 0x5004, 1);
    t("SHSTK_LOCK 1", 0x5003, 1);
    t("SHSTK_UNLOCK 1", 0x5004, 1);
    t("SHSTK_ENABLE 1", 0x5001, 1);
    t("SHSTK_DISABLE 1", 0x5002, 1);
    t("SHSTK_ENABLE 2", 0x5001, 2);
    t("SHSTK_ENABLE 3", 0x5001, 3);
    c = fork();
    if (!c) {
        t("child SHSTK_UNLOCK 1", 0x5004, 1);
        execl("/proc/self/exe", "archprctl", "x", (char *)NULL);
        _exit(1);
    }
    waitpid(c, NULL, 0);
    t("SHSTK 0x5006", 0x5006, 0);
    t("LAM GET_UNTAG_MASK", 0x4001, (unsigned long)&v);
    t("LAM ENABLE", 0x4002, 6);
    t("LAM MAX_TAG_BITS", 0x4003, (unsigned long)&v);
    t("SET_FS max", 0x1002, 0x7ffffffff000ULL);
    t("SET_GS max", 0x1001, 0x7ffffffff000ULL);
    t("GET_FS null", 0x1003, 0);
    t("GET_GS null", 0x1004, 0);
    t("unknown", 0x9999, 0);
    puts("TEST PASS archprctl");
    return 0;
}
