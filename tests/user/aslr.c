// Address-space randomization: what varies between execs, and within
// which ranges, under randomize_va_space 2/1/0 and ADDR_NO_RANDOMIZE.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/wait.h>
#include <unistd.h>

#define N 16
#define TOP 0x7ffffffff000UL
extern char end;
struct s { unsigned long stack, mmap, brk, vdso, random; };

static struct s sample(int pers) {
    int p[2];
    pipe(p);
    if (fork() == 0) {
        personality(pers);
        dup2(p[1], 1);
        char *av[] = {"aslr", "sub", 0};
        execv("/proc/self/exe", av);
        _exit(1);
    }
    close(p[1]);
    struct s r = {0};
    size_t got = 0;
    ssize_t n;
    while (got < sizeof r && (n = read(p[0], (char *)&r + got, sizeof r - got)) > 0)
        got += n;
    if (got != sizeof r)
        printf("sample: read %zu of %zu bytes\n", got, sizeof r);
    close(p[0]);
    wait(0);
    return r;
}

static void sysctl(const char *v) {
    int fd = open("/proc/sys/kernel/randomize_va_space", O_WRONLY);
    printf("set %s: %ld\n", v, (long)write(fd, v, strlen(v)));
    close(fd);
}

static void run(const char *what, int pers) {
    struct s v[N];
    for (int i = 0; i < N; i++)
        v[i] = sample(pers);
    int vary[5] = {0}, ok_stack = 1, ok_mmap = 1, ok_brk = 1, big_brk = 0;
    for (int i = 0; i < N; i++) {
        unsigned long *a = (unsigned long *)&v[i], *b = (unsigned long *)&v[0];
        for (int k = 0; k < 5; k++)
            vary[k] |= a[k] != b[k];
        ok_stack &= v[i].stack < TOP && v[i].stack > TOP - (16UL << 30) - (1 << 20);
        ok_mmap &= v[i].mmap < v[i].stack - (128UL << 20) && v[i].mmap > TOP - (1UL << 44) - (32UL << 30);
        unsigned long off = v[i].brk - (unsigned long)&end;
        // Diagnostics only: printed when a sample is out of range.
        int in = off < (1UL << 30) + 0x3000;
        if (!in)
            printf("%s: brk out of range: stack %lx mmap %lx brk %lx end %lx\n", what, v[i].stack,
                   v[i].mmap, v[i].brk, (unsigned long)&end);
        ok_brk &= in;
        big_brk |= off > (32UL << 20);
    }
    printf("%s: vary stack %d mmap %d brk %d vdso %d at_random %d; ranges stack %d mmap %d brk %d; brk beyond 32M %d\n",
           what, vary[0], vary[1], vary[2], vary[3], vary[4], ok_stack, ok_mmap, ok_brk, big_brk);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        int local;
        struct s r = {(unsigned long)&local,
                      (unsigned long)mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0),
                      (unsigned long)sbrk(0), getauxval(AT_SYSINFO_EHDR),
                      *(unsigned long *)getauxval(AT_RANDOM)};
        write(1, &r, sizeof r);
        return 0;
    }
    printf("first\n");
    int fd = open("/proc/sys/kernel/randomize_va_space", O_RDONLY);
    char b[8] = "";
    read(fd, b, 7);
    close(fd);
    printf("randomize_va_space: %s", b);
    run("full", 0);
    run("no randomize", ADDR_NO_RANDOMIZE);
    sysctl("1");
    run("conservative", 0);
    sysctl("0");
    run("off", 0);
    sysctl("3");
    sysctl("2");
    printf("TEST PASS aslr\n");
    return 0;
}
