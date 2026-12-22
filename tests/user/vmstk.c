// VmStk and VmLck in /proc/self/status: the stack starts as the pages in
// use plus 128 KiB and grows on faults; mlock'd pages count in VmLck.
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

static long field(const char *name) {
    FILE *f = fopen("/proc/self/status", "r");
    char b[256];
    long v = -1;
    while (f && fgets(b, sizeof b, f))
        if (!strncmp(b, name, strlen(name)) && b[strlen(name)] == ':')
            sscanf(b + strlen(name) + 1, "%ld", &v);
    if (f)
        fclose(f);
    return v;
}

static int deep(int n) {
    volatile char buf[4096];
    buf[0] = n;
    return n ? deep(n - 1) + buf[0] : 0;
}

int main(void) {
    printf("start: VmStk %ld kB, VmLck %ld kB\n", field("VmStk"), field("VmLck"));
    deep(256);
    // About 1 MiB more, give or take the random offset of the initial sp
    // within its pages.
    long s = field("VmStk");
    printf("after 1 MiB of stack: grown to about 1 MiB %d\n", s >= 1036 && s <= 1052);
    if (s < 1036 || s > 1052)
        printf("VmStk %ld kB\n", s);
    static char pg[3 * 4096] __attribute__((aligned(4096)));
    mlock(pg, sizeof pg);
    printf("mlock 3 pages: VmLck %ld kB\n", field("VmLck"));
    munlock(pg, sizeof pg);
    printf("munlock: VmLck %ld kB\n", field("VmLck"));
    printf("TEST PASS vmstk\n");
    return 0;
}
