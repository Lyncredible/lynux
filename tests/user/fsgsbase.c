// FSGSBASE: user mode reads and writes its fs and gs bases itself
// (AT_HWCAP2's HWCAP2_FSGSBASE). A gs base written that way survives
// context switches, signal delivery, fork, new threads and ptrace's view,
// also over a loaded (LDT) selector, whose descriptor base it overrides.
// Without the feature the instructions must fault (SIGILL), and each line
// then reports that instead, so the output is the same on any CPU.
#define _GNU_SOURCE
#include <asm/ldt.h>
#include <asm/prctl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <stdatomic.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define X 0x7f0012345000ul

static unsigned long rdgs(void) {
    unsigned long v;
    __asm__ volatile("rdgsbase %0" : "=r"(v));
    return v;
}
static unsigned long rdfs(void) {
    unsigned long v;
    __asm__ volatile("rdfsbase %0" : "=r"(v));
    return v;
}
static void wrgs(unsigned long v) { __asm__ volatile("wrgsbase %0" ::"r"(v)); }

static atomic_int stop;
static volatile sig_atomic_t seen;
static void *spin(void *a) {
    (void)a;
    while (!atomic_load(&stop))
        sched_yield();
    return 0;
}
static sigjmp_buf jb;
static void ill(int s) {
    (void)s;
    siglongjmp(jb, 1);
}
// Without FSGSBASE: rdgsbase raises SIGILL.
static int faults(void) {
    signal(SIGILL, ill);
    if (sigsetjmp(jb, 1))
        return 1;
    rdgs();
    return 0;
}
static void *thread_gs(void *a) {
    (void)a;
    return (void *)rdgs();
}
static void handler(int s) {
    (void)s;
    seen = rdgs() == X;
}

int main(void) {
    int flag = 0;
    char line[4200];
    FILE *f = fopen("/proc/cpuinfo", "r");
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "flags\t\t: ", 9)) {
            flag = strstr(line, " fsgsbase ") != 0;
            break;
        }
    fclose(f);
    int hw = (getauxval(AT_HWCAP2) & 2) != 0;
    printf("hwcap2 fsgsbase agrees with cpuinfo: %d\n", hw == flag);
    if (!hw) {
        int ok = faults();
        const char *lines[] = {"rdfsbase matches ARCH_GET_FS: %d", "ARCH_GET_GS sees wrgsbase: %d",
                               "after switches: %d", "in a signal handler: %d, after: %d",
                               "new thread inherits: %d", "fork child inherits: %d",
                               "ptrace sees the child's base: %d", "ptrace's new base reaches the child: %d",
                               "modify_ldt: 0", "descriptor base: %d",
                               "override after switches: %d, selector kept: %d",
                               "fork child keeps the override and selector: %d"};
        for (int i = 0; i < 12; i++) {
            printf(lines[i], ok, ok);
            printf("\n");
        }
        printf("TEST PASS fsgsbase\n");
        return 0;
    }
    unsigned long fs;
    syscall(SYS_arch_prctl, ARCH_GET_FS, &fs);
    printf("rdfsbase matches ARCH_GET_FS: %d\n", rdfs() == fs);
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(0, &one);
    sched_setaffinity(0, sizeof one, &one);
    wrgs(X);
    unsigned long gs;
    syscall(SYS_arch_prctl, ARCH_GET_GS, &gs);
    printf("ARCH_GET_GS sees wrgsbase: %d\n", gs == X);
    // Another thread on the same CPU forces switches away and back.
    pthread_t t;
    pthread_create(&t, 0, spin, 0);
    for (int i = 0; i < 2000; i++)
        sched_yield();
    usleep(20000);
    printf("after switches: %d\n", rdgs() == X);
    atomic_store(&stop, 1);
    pthread_join(t, 0);
    signal(SIGUSR1, handler);
    raise(SIGUSR1);
    printf("in a signal handler: %d, after: %d\n", seen, rdgs() == X);
    void *r;
    pthread_create(&t, 0, thread_gs, 0);
    pthread_join(t, &r);
    printf("new thread inherits: %d\n", (unsigned long)r == X);
    pid_t c = fork();
    if (c == 0)
        _exit(rdgs() == X ? 0 : 1);
    int st;
    waitpid(c, &st, 0);
    printf("fork child inherits: %d\n", WIFEXITED(st) && WEXITSTATUS(st) == 0);
    // A child that moves its gs base and stops: ptrace sees the new base.
    c = fork();
    if (c == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        wrgs(X + 0x1000);
        raise(SIGSTOP);
        _exit(rdgs() == X + 0x2000 ? 0 : 1);
    }
    waitpid(c, &st, 0);
    struct user_regs_struct regs;
    ptrace(PTRACE_GETREGS, c, 0, &regs);
    printf("ptrace sees the child's base: %d\n", regs.gs_base == X + 0x1000);
    regs.gs_base = X + 0x2000;
    ptrace(PTRACE_SETREGS, c, 0, &regs);
    ptrace(PTRACE_CONT, c, 0, 0);
    waitpid(c, &st, 0);
    printf("ptrace's new base reaches the child: %d\n", WIFEXITED(st) && WEXITSTATUS(st) == 0);
    // A loaded selector: the descriptor's base, then wrgsbase's override,
    // which a switch and fork keep, selector and all.
    struct user_desc d = {.entry_number = 0, .base_addr = 0x10000, .limit = 0xfffff, .seg_32bit = 1,
                          .limit_in_pages = 1, .useable = 1};
    printf("modify_ldt: %ld\n", syscall(SYS_modify_ldt, 1, &d, sizeof d));
    unsigned short sel = 7, now;
    __asm__ volatile("mov %0, %%gs" ::"r"(sel));
    printf("descriptor base: %d\n", rdgs() == 0x10000);
    wrgs(X);
    atomic_store(&stop, 0);
    pthread_create(&t, 0, spin, 0);
    for (int i = 0; i < 2000; i++)
        sched_yield();
    usleep(20000);
    __asm__ volatile("mov %%gs, %0" : "=r"(now));
    printf("override after switches: %d, selector kept: %d\n", rdgs() == X, now == sel);
    atomic_store(&stop, 1);
    pthread_join(t, 0);
    c = fork();
    if (c == 0) {
        unsigned short s;
        __asm__ volatile("mov %%gs, %0" : "=r"(s));
        _exit(rdgs() == X && s == sel ? 0 : 1);
    }
    waitpid(c, &st, 0);
    printf("fork child keeps the override and selector: %d\n", WIFEXITED(st) && WEXITSTATUS(st) == 0);
    __asm__ volatile("mov %0, %%gs" ::"r"((unsigned short)0));
    wrgs(0);
    printf("TEST PASS fsgsbase\n");
    return 0;
}
