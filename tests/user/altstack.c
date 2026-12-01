// Alternate signal stacks with the XSAVE-sized frame: AT_MINSIGSTKSZ covers
// the frame, a stack of that size works, a frame that does not fit kills
// with SIGSEGV instead of writing below the stack, and sigaltstack's checks.
#define _GNU_SOURCE
#include <alloca.h>
#include <cpuid.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AT_MINSIGSTKSZ
#define AT_MINSIGSTKSZ 51
#endif

static int fails;
#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); \
            fails++;                                                              \
        }                                                                         \
    } while (0)

enum { GUARD = 4096 };
static unsigned char *region;
static size_t ssize;
static volatile int *depth;
static volatile int on_alt, eperm;

static int intact(void) {
    for (int i = 0; i < GUARD; i++)
        if (region[i] != 0xab) return 0;
    return 1;
}

static void h(int sig) {
    (void)sig;
    volatile char here;
    unsigned char *s = region + GUARD;
    on_alt = (unsigned char *)&here >= s && (unsigned char *)&here < s + ssize;
    stack_t n = {.ss_sp = s, .ss_size = ssize};
    eperm = sigaltstack(&n, 0) == -1 && errno == EPERM;
}

static void nest(int sig) {
    // Use up the stack until about 300 bytes are left (the red zone below
    // rsp still on it), then a nested frame cannot fit.
    volatile char here;
    long left = (unsigned char *)&here - (region + GUARD);
    if (++*depth < 3) {
        volatile char *pad = alloca(left > 300 ? left - 300 : 1);
        pad[0] = 0;
        raise(sig);
    }
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    unsigned long m = getauxval(AT_MINSIGSTKSZ);
    unsigned a, b, c, d, xs = 512;
    __cpuid(1, a, b, c, d);
    if (c & (1u << 27)) __cpuid_count(0xd, 0, a, xs, c, d); // OSXSAVE: XSAVE size
    printf("minsigstksz %lu xsave %u\n", m, xs);
    CHECK(m >= xs + 440); // the XSAVE area and the 440-byte frame
    ssize = m < MINSIGSTKSZ ? MINSIGSTKSZ : m;
    region = mmap(0, GUARD + ssize + GUARD, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    memset(region, 0xab, GUARD);
    depth = (int *)(region + GUARD + ssize);

    // sigaltstack's checks.
    stack_t st = {.ss_sp = region + GUARD, .ss_size = 1000};
    CHECK(sigaltstack(&st, 0) == -1 && errno == ENOMEM);
    st.ss_size = ssize;
    st.ss_flags = 5;
    CHECK(sigaltstack(&st, 0) == -1 && errno == EINVAL);
    st.ss_flags = 0;
    CHECK(sigaltstack(&st, 0) == 0);
    stack_t old;
    CHECK(sigaltstack(0, &old) == 0 && old.ss_size == ssize && old.ss_flags == 0);

    // A stack of the advertised size takes a frame; nothing below it is touched.
    struct sigaction sa = {.sa_handler = h, .sa_flags = SA_ONSTACK};
    sigaction(SIGUSR1, &sa, 0);
    CHECK(raise(SIGUSR1) == 0 && on_alt && eperm);
    CHECK(intact());
    puts("fits ok");

    // Nested frames that overflow it: SIGSEGV, still nothing written below.
    pid_t p = fork();
    if (p == 0) {
        alarm(10);
        struct sigaction n = {.sa_handler = nest, .sa_flags = SA_ONSTACK | SA_NODEFER};
        sigaction(SIGUSR2, &n, 0);
        raise(SIGUSR2);
        _exit(0);
    }
    int ws;
    CHECK(waitpid(p, &ws, 0) == p);
    CHECK(WIFSIGNALED(ws) && WTERMSIG(ws) == SIGSEGV);
    CHECK(*depth == 1);
    CHECK(intact());
    puts("overflow ok");

    if (!fails) puts("TEST PASS altstack");
    return fails != 0;
}
