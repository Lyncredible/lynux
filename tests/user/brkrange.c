// brk(2) with addresses it cannot use: below the heap start, past the top
// of user space, or ~0. Each fails by returning the current break, and the
// heap (and malloc on it) stays usable, as Linux.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>

static long brk_(unsigned long a) { return syscall(SYS_brk, a); }

int main(void) {
    long cur = brk_(0);
    long grown = brk_(cur + 65536);
    printf("grow %d\n", grown == cur + 65536);
    char *p = (char *)cur;
    memset(p, 'x', 65536);
    unsigned long bad[] = {~0UL, ~0UL - 4095, 0x800000000000UL, 0x7ffffffff001UL, 0x1000};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++)
        printf("bad %u unchanged %d\n", i, brk_(bad[i]) == grown);
    printf("heap kept %d\n", p[0] == 'x' && p[65535] == 'x');
    char *m = malloc(1 << 20);
    memset(m, 1, 1 << 20);
    printf("malloc ok %d\n", m != NULL);
    printf("TEST PASS brkrange\n");
    return 0;
}
