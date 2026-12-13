// cflags: -static-pie
// A static PIE has no interpreter: Linux loads it in the mmap area (load
// bias 0 for get_unmapped_area), and puts brk at ELF_ET_DYN_BASE when
// randomizing.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/personality.h>
#include <sys/wait.h>
#include <unistd.h>

static void maps(void) {
    char buf[8192];
    int fd = open("/proc/self/maps", O_RDONLY);
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    unsigned long img_lo = ~0UL, img_hi = 0, vdso_hi = 0, heap = 0;
    printf("order:");
    for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n")) {
        unsigned long lo, hi, ino;
        char perm[8], off[16], dev[16], name[256] = "";
        sscanf(l, "%lx-%lx %7s %15s %15s %lu %255s", &lo, &hi, perm, off, dev, &ino, name);
        const char *what = name[0] == '/' ? "file" : name[0] ? name : "anon";
        printf(" %s:%s", what, perm);
        if (name[0] == '/') {
            img_lo = lo < img_lo ? lo : img_lo;
            img_hi = hi;
        } else if (!name[0] && lo == img_hi) {
            img_hi = hi; // bss
        }
        if (!strcmp(name, "[vdso]"))
            vdso_hi = hi;
        if (!strcmp(name, "[heap]"))
            heap = lo;
    }
    printf("\nimage ends at mmap base: %d\n", img_hi == 0x7ffff7fff000UL);
    printf("vdso right below image: %d\n", vdso_hi == img_lo);
    printf("heap at dyn base + page: %d\n", heap == 0x555555555000UL);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        unsigned long main_at = (unsigned long)&main, brk = (unsigned long)sbrk(0);
        printf("sub main %s brk %s base %lx\n",
               main_at > brk ? "above-brk" : "below-brk",
               brk >= 0x555555554000UL && brk < 0x555555554000UL + (2UL << 30) ? "dyn-base" : "after-image",
               getauxval(AT_BASE));
        fflush(stdout);
        return 0;
    }
    printf("first\n");
    if (!(personality(0xffffffff) & ADDR_NO_RANDOMIZE)) {
        // Randomized: where things land.
        for (int i = 0; i < 2; i++) {
            if (fork() == 0) {
                char *av[] = {"x", "sub", 0};
                execv("/proc/self/exe", av);
                _exit(1);
            }
            wait(0);
        }
        personality(ADDR_NO_RANDOMIZE);
        execv("/proc/self/exe", argv);
    }
    maps();
    if (fork() == 0) {
        char *av[] = {"x", "sub", 0};
        execv("/proc/self/exe", av);
        _exit(1);
    }
    wait(0);
    printf("TEST PASS staticpie\n");
    return 0;
}
