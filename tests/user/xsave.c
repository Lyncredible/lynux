// AVX state (XSAVE): kept across context switches and fork, saved in
// signal frames in Linux's xstate format (and taken back from them), and
// visible to ptrace as NT_X86_XSTATE.
#define _GNU_SOURCE
#include <cpuid.h>
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                         \
    do {                                                                                 \
        if (!(c)) {                                                                      \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);        \
            fails++;                                                                     \
        }                                                                                \
    } while (0)

// 16 ymm registers, 32 bytes each.
typedef struct {
    uint8_t b[16][32];
} ymms;

static void fill(ymms *y, int seed) {
    for (int r = 0; r < 16; r++)
        for (int i = 0; i < 32; i++) y->b[r][i] = (uint8_t)(seed * 31 + r * 7 + i);
}

#define LOAD(p)                                                                          \
    "vmovdqu 0(" p "), %%ymm0\n vmovdqu 32(" p "), %%ymm1\n vmovdqu 64(" p "), %%ymm2\n"     \
    "vmovdqu 96(" p "), %%ymm3\n vmovdqu 128(" p "), %%ymm4\n vmovdqu 160(" p "), %%ymm5\n"  \
    "vmovdqu 192(" p "), %%ymm6\n vmovdqu 224(" p "), %%ymm7\n vmovdqu 256(" p "), %%ymm8\n" \
    "vmovdqu 288(" p "), %%ymm9\n vmovdqu 320(" p "), %%ymm10\n vmovdqu 352(" p "), %%ymm11\n" \
    "vmovdqu 384(" p "), %%ymm12\n vmovdqu 416(" p "), %%ymm13\n vmovdqu 448(" p "), %%ymm14\n" \
    "vmovdqu 480(" p "), %%ymm15\n"
#define STORE(p)                                                                         \
    "vmovdqu %%ymm0, 0(" p ")\n vmovdqu %%ymm1, 32(" p ")\n vmovdqu %%ymm2, 64(" p ")\n"     \
    "vmovdqu %%ymm3, 96(" p ")\n vmovdqu %%ymm4, 128(" p ")\n vmovdqu %%ymm5, 160(" p ")\n"  \
    "vmovdqu %%ymm6, 192(" p ")\n vmovdqu %%ymm7, 224(" p ")\n vmovdqu %%ymm8, 256(" p ")\n" \
    "vmovdqu %%ymm9, 288(" p ")\n vmovdqu %%ymm10, 320(" p ")\n vmovdqu %%ymm11, 352(" p ")\n" \
    "vmovdqu %%ymm12, 384(" p ")\n vmovdqu %%ymm13, 416(" p ")\n vmovdqu %%ymm14, 448(" p ")\n" \
    "vmovdqu %%ymm15, 480(" p ")\n"
#define CLOBBERS                                                                         \
    "rax", "rcx", "rdx", "rsi", "rdi", "r11", "memory", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", \
        "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14",    \
        "xmm15"

// Load `in`, make syscall `nr`(a, b) `n` times, store into `out`.
static void around_syscall(const ymms *in, ymms *out, long nr, long a, long b, int n) {
    __asm__ volatile(LOAD("%0") "1: mov %3, %%rax\n mov %4, %%rdi\n mov %5, %%rsi\n syscall\n"
                     "decl %2\n jnz 1b\n" STORE("%1")
                     : "+r"(in), "+r"(out), "+r"(n)
                     : "r"(nr), "r"(a), "r"(b), "m"(*in)
                     : CLOBBERS);
}

static unsigned avx_off, xsize;

static void on_usr1(int sig, siginfo_t *si, void *ctx) {
    (void)sig;
    (void)si;
    ucontext_t *uc = ctx;
    __asm__ volatile("vpcmpeqb %%ymm0, %%ymm0, %%ymm0\n vpcmpeqb %%ymm1, %%ymm1, %%ymm1"
                     ::: "xmm0", "xmm1");
    CHECK(uc->uc_flags & 1); // UC_FP_XSTATE
    uint8_t *fp = (uint8_t *)uc->uc_mcontext.fpregs;
    uint32_t m1, ext, sz, m2;
    uint64_t xf;
    memcpy(&m1, fp + 464, 4);
    memcpy(&ext, fp + 468, 4);
    memcpy(&xf, fp + 472, 8);
    memcpy(&sz, fp + 480, 4);
    CHECK(m1 == 0x46505853 && sz == xsize && ext == xsize + 4 && (xf & 7) == 7);
    memcpy(&m2, fp + sz, 4);
    CHECK(m2 == 0x46505845);
    // ymm0's upper half as loaded (seed 5), then change ymm1's.
    ymms want;
    fill(&want, 5);
    CHECK(memcmp(fp + avx_off, want.b[0] + 16, 16) == 0);
    memset(fp + avx_off + 16, 0xab, 16);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    unsigned a, b, c, d;
    __cpuid(1, a, b, c, d);
    if (!(c & (1 << 28))) {
        puts("no AVX on this CPU");
        puts("TEST PASS xsave");
        return 0;
    }
    CHECK(c & (1 << 27)); // OSXSAVE
    uint32_t lo, hi;
    __asm__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    CHECK((lo & 7) == 7);
    __cpuid_count(0xd, 0, a, b, c, d);
    xsize = b;
    __cpuid_count(0xd, 2, a, b, c, d);
    avx_off = b;
    CHECK(avx_off == 576);

    // Context switches: parent and child each keep their own registers.
    ymms in, out;
    pid_t k = fork();
    fill(&in, k == 0 ? 1 : 2);
    around_syscall(&in, &out, SYS_sched_yield, 0, 0, 2000);
    if (k == 0) _exit(memcmp(&in, &out, sizeof in) != 0);
    CHECK(memcmp(&in, &out, sizeof in) == 0);
    int st;
    CHECK(waitpid(k, &st, 0) == k && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("switch ok");

    // A signal handler that clobbers them; the frame's copy comes back,
    // with its change to ymm1.
    struct sigaction sa = {.sa_sigaction = on_usr1, .sa_flags = SA_SIGINFO};
    sigaction(SIGUSR1, &sa, 0);
    fill(&in, 5);
    around_syscall(&in, &out, SYS_kill, getpid(), SIGUSR1, 1);
    ymms want = in;
    memset(want.b[1] + 16, 0xab, 16);
    CHECK(memcmp(&want, &out, sizeof want) == 0);
    puts("signal ok");

    // ptrace: NT_X86_XSTATE shows the stopped child's registers and
    // changes them.
    k = fork();
    if (k == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        fill(&in, 9);
        around_syscall(&in, &out, SYS_kill, getpid(), SIGSTOP, 1);
        fill(&in, 9);
        memset(in.b[3] + 16, 0x5a, 16);
        _exit(memcmp(&in, &out, sizeof in) != 0);
    }
    CHECK(waitpid(k, &st, 0) == k && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
    uint8_t xs[4096] = {0};
    struct iovec iov = {xs, sizeof xs};
    CHECK(ptrace(PTRACE_GETREGSET, k, NT_X86_XSTATE, &iov) == 0 && iov.iov_len == xsize);
    uint64_t xcr0;
    memcpy(&xcr0, xs + 464, 8);
    CHECK(xcr0 == (lo | (uint64_t)hi << 32));
    fill(&want, 9);
    CHECK(memcmp(xs + 160 + 2 * 16, want.b[2], 16) == 0);  // xmm2
    CHECK(memcmp(xs + avx_off + 32, want.b[2] + 16, 16) == 0); // ymm2 high
    memset(xs + avx_off + 48, 0x5a, 16);
    iov.iov_len = xsize;
    CHECK(ptrace(PTRACE_SETREGSET, k, NT_X86_XSTATE, &iov) == 0);
    CHECK(ptrace(PTRACE_CONT, k, 0, 0) == 0);
    CHECK(waitpid(k, &st, 0) == k && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("ptrace ok");

    if (fails == 0) puts("TEST PASS xsave");
    return fails != 0;
}
