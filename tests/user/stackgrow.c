// The main stack starts small (used pages + 128 KiB) and grows on faults
// below it, up to RLIMIT_STACK and not into the 1 MiB guard gap above
// another mapping; MAP_GROWSDOWN mappings grow too.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static void stack_vma(unsigned long *s, unsigned long *e) {
    char b[16384];
    int f = open("/proc/self/maps", O_RDONLY);
    int n = read(f, b, sizeof b - 1);
    close(f);
    b[n > 0 ? n : 0] = 0;
    char *l = strstr(b, "[stack]");
    while (l > b && l[-1] != '\n') l--;
    sscanf(l, "%lx-%lx", s, e);
}
static unsigned long startstack(void) {
    char b[4096];
    int f = open("/proc/self/stat", O_RDONLY);
    int n = read(f, b, sizeof b - 1);
    close(f);
    b[n > 0 ? n : 0] = 0;
    char *s = strrchr(b, ')') + 2;
    for (int i = 3; i < 28; i++) s = strchr(s, ' ') + 1;
    return strtoul(s, NULL, 10);
}

static volatile long sink;
static long use(long kb) {
    volatile char buf[1024];
    buf[0] = (char)kb;
    if (kb <= 1) return buf[0];
    return use(kb - 1) + buf[0];
}

static void segv(int sig, siginfo_t *si, void *c) {
    (void)c;
    static char m[96];
    int n = snprintf(m, sizeof m, "SIGSEGV %d code %d\n", sig == SIGSEGV, si->si_code);
    write(1, m, n);
    _exit(0);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    unsigned long s, e;
    stack_vma(&s, &e);
    unsigned long sp = startstack();
    printf("initial: startstack in [stack]: %d, at most 8 MiB: %d\n", sp >= s && sp < e, e - s <= (8UL << 20));
    sink = use(1024);
    unsigned long s2, e2;
    stack_vma(&s2, &e2);
    printf("after 1 MiB: grew %d, end same %d, size >= 1 MiB: %d\n", s2 < s, e2 == e, e2 - s2 >= (1UL << 20));

    // A syscall writing into a not-yet-grown part of the stack grows it.
    pid_t c = fork();
    if (!c) {
        char big[512 << 10];
        int f = open("/proc/self/maps", O_RDONLY);
        ssize_t r = read(f, big, sizeof big);
        printf("read into deep stack buffer: %d\n", r > 0);
        _exit(0);
    }
    waitpid(c, NULL, 0);

    // RLIMIT_STACK bounds growth: SIGSEGV (SEGV_MAPERR) on an alternate stack.
    c = fork();
    if (!c) {
        struct rlimit rl = {512 << 10, 512 << 10};
        setrlimit(RLIMIT_STACK, &rl);
        stack_t ss = {.ss_sp = malloc(65536), .ss_size = 65536};
        sigaltstack(&ss, NULL);
        struct sigaction sa = {.sa_sigaction = segv, .sa_flags = SA_SIGINFO | SA_ONSTACK};
        sigaction(SIGSEGV, &sa, NULL);
        sink = use(2048);
        printf("no fault\n");
        _exit(1);
    }
    int st;
    waitpid(c, &st, 0);

    // The guard gap: a mapping within 1 MiB below the stack stops growth.
    c = fork();
    if (!c) {
        stack_vma(&s, &e);
        // 1.25 MiB below the current start: growing more than 256 KiB
        // would come within the 1 MiB gap above it.
        void *p = mmap((void *)(s - (1 << 20) - (256 << 10)), 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        printf("guard mapping: %d\n", p != MAP_FAILED);
        stack_t ss = {.ss_sp = malloc(65536), .ss_size = 65536};
        sigaltstack(&ss, NULL);
        struct sigaction sa = {.sa_sigaction = segv, .sa_flags = SA_SIGINFO | SA_ONSTACK};
        sigaction(SIGSEGV, &sa, NULL);
        sink = use(2048);
        stack_vma(&s2, &e2);
        printf("no fault (grew to %lu KiB above the mapping)\n", (s2 - (unsigned long)p) / 1024);
        _exit(1);
    }
    waitpid(c, &st, 0);

    // MAP_GROWSDOWN: touching the page below the mapping extends it.
    char *g = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);
    g[-1] = 1;
    char b[16384];
    int f = open("/proc/self/maps", O_RDONLY);
    int n = read(f, b, sizeof b - 1);
    close(f);
    b[n] = 0;
    char want[64];
    sprintf(want, "%lx-%lx ", (unsigned long)g - 4096, (unsigned long)g + 8192);
    printf("MAP_GROWSDOWN grew one page: %d\n", strstr(b, want) != NULL);
    puts("TEST PASS stackgrow");
    return 0;
}
