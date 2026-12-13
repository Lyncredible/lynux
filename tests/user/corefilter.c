#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
// Core dump contents per coredump_filter bit and MADV_DONTDUMP (Linux's
// vma_dump_size). Identical to Linux 7.0; the filter parses with base 0
// ("10" is 0xa, "1f" is refused).
static unsigned long base;
static void put(const char *p, const char *v) { int fd = open(p, O_WRONLY); write(fd, v, strlen(v)); close(fd); }
static void run(const char *filter, int dontdump) {
    unlink("core");
    pid_t c = fork();
    if (!c) {
        put("/proc/self/coredump_filter", filter);
        char *r = (char *)base;
        char *ap = mmap(r, 2 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); ap[0] = 1;
        mmap(r + (3 << 12), 1 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); // untouched
        char *pn = mmap(r + (5 << 12), 1 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); pn[0] = 1; mprotect(pn, 4096, PROT_NONE);
        char *as = mmap(r + (7 << 12), 1 << 12, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0); as[0] = 1;
        int fd = open("/proc/self/exe", O_RDONLY);
        mmap(r + (9 << 12), 1 << 12, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);                      // ELF header
        mmap(r + (11 << 12), 1 << 12, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 4096);                  // not at 0
        char *fw = mmap(r + (13 << 12), 1 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 4096); fw[0] = 1;
        mmap(r + (15 << 12), 1 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 8192); // writable, untouched
        int tf = open("data", O_RDWR | O_CREAT | O_TRUNC, 0644); ftruncate(tf, 4096);
        char *fs = mmap(r + (17 << 12), 1 << 12, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, tf, 0); fs[0] = 1;
        mmap(r + (19 << 12), 1 << 12, PROT_READ, MAP_PRIVATE | MAP_FIXED, tf, 0); // non-ELF file at 0
        if (dontdump) { madvise(r, 2 << 12, MADV_DONTDUMP); madvise(r + (7 << 12), 4096, MADV_DONTDUMP); }
        struct rlimit rl = {RLIM_INFINITY, RLIM_INFINITY}; setrlimit(RLIMIT_CORE, &rl);
        abort();
    }
    int st; waitpid(c, &st, 0);
    int fd = open("core", O_RDONLY); struct stat sb; fstat(fd, &sb);
    char *b = mmap(0, sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0); close(fd);
    Elf64_Ehdr *e = (void *)b; Elf64_Phdr *ph = (void *)(b + e->e_phoff);
    printf("filter %s%s core %d:", filter, dontdump ? " dontdump" : "", WCOREDUMP(st) ? 1 : 0);
    for (int i = 0; i < e->e_phnum; i++) if (ph[i].p_type == PT_LOAD && ph[i].p_vaddr >= base && ph[i].p_vaddr < base + (32 << 12)) printf(" +%lx:%lx", (ph[i].p_vaddr - base) >> 12, ph[i].p_filesz >> 12);
    printf("\n");
    munmap(b, sb.st_size);
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    chdir("/tmp");
    put("/proc/sys/kernel/core_pattern", "core");
    char *r = mmap(0, 32 << 12, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); base = (unsigned long)r; munmap(r, 32 << 12);
    const char *fl[] = {"33", "0", "1", "2", "4", "8", "10", "1f", "3f"};
    for (unsigned i = 0; i < sizeof fl / sizeof *fl; i++) run(fl[i], 0);
    run("33", 1); run("3f", 1);
    printf("TEST PASS corefilter\n");
    return 0;
}
