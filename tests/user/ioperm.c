// x86-64 ioperm(2) and iopl(2): validation, permissions, TSS bitmap enforcement,
// CLI/STI emulation under iopl(3), and inheritance across fork/clone/execve.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/io.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

static unsigned long get_rflags(void) {
    unsigned long f;
    asm volatile("pushfq; pop %0" : "=r"(f));
    return f;
}

static void segv_handler(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    if (sig == SIGSEGV && si->si_code == SI_KERNEL && si->si_addr == NULL)
        _exit(77);
    _exit(88);
}

static void expect_gp(void (*fn)(void)) {
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        struct sigaction sa = {0};
        sa.sa_sigaction = segv_handler;
        sa.sa_flags = SA_SIGINFO;
        CHECK(sigaction(SIGSEGV, &sa, NULL) == 0);
        fn();
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 77);
}

static void do_inb_80(void) { (void)inb(0x80); }
static void do_inb_81(void) { (void)inb(0x81); }
static void do_cli(void) { asm volatile("cli"); }
static void do_sti(void) { asm volatile("sti"); }

static void *thread_fn(void *arg) {
    (void)arg;
    // Inherited port 0x80 from creator.
    (void)inb(0x80);
    // Turning off in child thread does not affect parent.
    CHECK(ioperm(0x80, 1, 0) == 0);
    expect_gp(do_inb_80);
    return (void *)1;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (argc > 1) {
        // Exec child verifies permissions are preserved across execve.
        if (argv[1][0] == 'p') {
            (void)inb(0x80);
            expect_gp(do_inb_81);
            return 0;
        }
        if (argv[1][0] == 'l') {
            (void)inb(0x81);
            asm volatile("cli");
            asm volatile("sti");
            return 0;
        }
        return 2;
    }

    // Argument validation before capability checks.
    ERR(syscall(SYS_iopl, 4), EINVAL);
    ERR(syscall(SYS_iopl, 99), EINVAL);
    ERR(syscall(SYS_ioperm, 0x80, 0, 1), EINVAL);
    ERR(syscall(SYS_ioperm, 0x80, 0, 0), EINVAL);
    ERR(syscall(SYS_ioperm, 65536, 0, 1), EINVAL);
    ERR(syscall(SYS_ioperm, 65535, 2, 1), EINVAL);
    ERR(syscall(SYS_ioperm, 65535, 2, 0), EINVAL);
    ERR(syscall(SYS_ioperm, 0, 65537, 1), EINVAL);
    ERR(syscall(SYS_ioperm, (unsigned long)-1, 2, 1), EINVAL);

    // Unprivileged user checks: validation before EPERM, lowering/revoking allowed.
    CHECK(iopl(3) == 0);
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(setgid(1000) == 0 && setuid(1000) == 0);
        ERR(syscall(SYS_iopl, 4), EINVAL);
        ERR(syscall(SYS_ioperm, 65535, 2, 1), EINVAL);
        ERR(syscall(SYS_ioperm, 0x80, 0, 1), EINVAL);
        // Lowering iopl works without CAP_SYS_RAWIO; raising again fails EPERM.
        CHECK(iopl(2) == 0);
        ERR(iopl(3), EPERM);
        CHECK(iopl(1) == 0);
        CHECK(iopl(0) == 0);
        ERR(iopl(1), EPERM);
        // Enabling port fails EPERM; disabling succeeds.
        ERR(ioperm(0x80, 1, 1), EPERM);
        CHECK(ioperm(0x80, 1, 0) == 0);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(iopl(0) == 0);
    puts("args ok");

    // Denied by default.
    expect_gp(do_inb_80);
    expect_gp(do_cli);

    // ioperm grants exact port range (any non-zero turn_on enables).
    CHECK(ioperm(0x80, 1, 2) == 0);
    (void)inb(0x80);
    outb(0, 0x80);
    expect_gp(do_inb_81);

    // Full 65536-port range succeeds and revokes cleanly.
    CHECK(ioperm(0, 65536, 1) == 0);
    (void)inb(0x81);
    CHECK(ioperm(0, 65536, 0) == 0);
    expect_gp(do_inb_80);
    expect_gp(do_inb_81);

    // Inheritance across fork, clone (pthread), and execve.
    CHECK(ioperm(0x80, 1, 1) == 0);
    pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        (void)inb(0x80);
        _exit(0);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    pthread_t th;
    void *ret = NULL;
    CHECK(pthread_create(&th, NULL, thread_fn, NULL) == 0);
    CHECK(pthread_join(th, &ret) == 0 && ret == (void *)1);
    // Parent still has port 0x80 enabled.
    (void)inb(0x80);

    pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        execl("/proc/self/exe", "ioperm", "p", (char *)NULL);
        _exit(99);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("ioperm ok");

    // iopl(3): EFLAGS.IOPL stays 0, all ports open, CLI/STI emulated as no-ops.
    CHECK(iopl(1) == 0 && ((get_rflags() >> 12) & 3) == 0);
    CHECK(iopl(2) == 0 && ((get_rflags() >> 12) & 3) == 0);
    CHECK(iopl(3) == 0 && ((get_rflags() >> 12) & 3) == 0);
    (void)inb(0x81);
    asm volatile("cli");
    asm volatile("sti");

    pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        execl("/proc/self/exe", "ioperm", "l", (char *)NULL);
        _exit(99);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // Lowering iopl back to 0 restores the saved ioperm bitmap (0x80 allowed, 0x81 & cli denied).
    CHECK(iopl(0) == 0);
    (void)inb(0x80);
    expect_gp(do_inb_81);
    expect_gp(do_cli);
    expect_gp(do_sti);

    CHECK(ioperm(0x80, 1, 0) == 0);
    expect_gp(do_inb_80);
    puts("iopl ok");

    puts("TEST PASS ioperm");
    return 0;
}
