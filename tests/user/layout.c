#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/wait.h>
static void maps(const char *what) {
    char buf[8192];
    int fd = open("/proc/self/maps", O_RDONLY);
    int n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    printf("== %s\n", what);
    for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n")) {
        char range[64], perm[8], off[16], dev[16], name[256] = "";
        unsigned long ino;
        sscanf(l, "%63s %7s %15s %15s %lu %255s", range, perm, off, dev, &ino, name);
        // The executable, its bss and heap depend on the binary's size.
        if (strtoul(range, NULL, 16) < 0x100000000UL)
            printf("low %s %s\n", perm, name[0] == '/' ? "file" : name);
        else
            printf("%s %s %s %s\n", range, perm, off, name[0] == '/' ? "file" : name);
    }
}
int main(int argc, char **argv) {
    if (!(personality(0xffffffff) & ADDR_NO_RANDOMIZE)) {
        personality(ADDR_NO_RANDOMIZE);
        execv("/proc/self/exe", argv);
    }
    if (argc > 1) {
        void *p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        void *q = mmap(NULL, 1 << 20, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        printf("sub p %p q %p\n", p, q);
        maps("sub");
        return 0;
    }
    printf("first\n");
    maps("start");
    void *a = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *b = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *c = mmap(NULL, 3 << 12, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect((char *)c + 4096, 4096, PROT_READ | PROT_WRITE);
    mprotect((char *)c + 4096, 4096, PROT_READ);
    printf("a %p b %p c %p\n", a, b, c);
    void *big = malloc(1 << 20);
    printf("big %p\n", big);
    maps("after");
    // Other stack limits: the mmap base moves; unlimited is bottom-up.
    rlim_t lims[] = {512 << 20, RLIM_INFINITY};
    for (int i = 0; i < 2; i++) {
        if (fork() == 0) {
            struct rlimit rl = {lims[i], RLIM_INFINITY};
            setrlimit(RLIMIT_STACK, &rl);
            char *av[] = {"x", "sub", 0};
            execv("/proc/self/exe", av);
            _exit(1);
        }
        wait(0);
    }
    printf("TEST PASS layout\n");
    return 0;
}
