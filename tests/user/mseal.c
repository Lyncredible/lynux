// seal(2), protection keys without PKU, and mprotect's Linux order.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((long)(c) == -1 && errno == (e))
#define P 4096

static long seal(void *a, unsigned long len, unsigned long flags) {
    return syscall(462, a, len, flags);
}

// Permissions of the page at `a` in /proc/self/maps ("rw", "r-", ...).
static const char *perm(void *a) {
    static char out[3];
    char line[512];
    FILE *f = fopen("/proc/self/maps", "r");
    CHECK(f);
    strcpy(out, "--");
    while (fgets(line, sizeof line, f)) {
        unsigned long s, e;
        char p[5];
        if (sscanf(line, "%lx-%lx %4s", &s, &e, p) == 3 && s <= (unsigned long)a && (unsigned long)a < e) {
            out[0] = p[0];
            out[1] = p[1];
        }
    }
    fclose(f);
    return out;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    char *m = mmap(0, 8 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);

    ERR(seal(m, P, 1), EINVAL);
    ERR(seal(m + 1, P, 0), EINVAL);
    ERR(seal(m, -P, 0), EINVAL);
    ERR(seal((void *)P, P, 0), ENOMEM);
    CHECK(seal(m, 0, 0) == 0);
    CHECK(seal(m + P, 100, 0) == 0); // page 1
    CHECK(seal(m + P, P, 0) == 0);   // again
    ERR(mprotect(m + P, P, PROT_READ), EPERM);
    ERR(mprotect(m + P, P, PROT_READ | PROT_WRITE), EPERM);
    CHECK(mprotect(m + 2 * P, P, PROT_READ) == 0);
    CHECK(mprotect(m + 2 * P, P, PROT_READ | PROT_WRITE) == 0);
    ERR(munmap(m + P, P), EPERM);
    ERR(munmap(m, 3 * P), EPERM);
    CHECK(strcmp(perm(m), "rw") == 0 && strcmp(perm(m + 2 * P), "rw") == 0);
    ERR(mremap(m + P, P, 2 * P, 0), EPERM);
    ERR(mremap(m + P, P, 0, 0), EINVAL);
    ERR(mremap(m + 5 * P, P, P, MREMAP_MAYMOVE | MREMAP_FIXED, m + P), EPERM);
    ERR(mmap(m + P, P, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0), EPERM);
    CHECK(madvise(m + P, P, MADV_DONTNEED) == 0);
    CHECK(madvise(m + P, P, MADV_WILLNEED) == 0);
    m[P] = 5;
    CHECK(m[P] == 5);
    char *ro = mmap(0, P, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(seal(ro, P, 0) == 0);
    ERR(madvise(ro, P, MADV_DONTNEED), EPERM);
    ERR(madvise(ro, P, MADV_FREE), EPERM);
    CHECK(madvise(ro, P, MADV_WILLNEED) == 0);
    puts("mseal ok");

    // mprotect changes mappings in order up to a hole or a sealed one.
    char *n = mmap(0, 6 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(munmap(n + 3 * P, P) == 0);
    ERR(mprotect(n, 5 * P, PROT_READ), ENOMEM);
    CHECK(strcmp(perm(n), "r-") == 0 && strcmp(perm(n + 2 * P), "r-") == 0 && strcmp(perm(n + 4 * P), "rw") == 0);
    CHECK(mprotect(n, 3 * P, PROT_READ | PROT_WRITE) == 0);
    CHECK(seal(n + 2 * P, P, 0) == 0);
    ERR(mprotect(n, 3 * P, PROT_READ), EPERM);
    CHECK(strcmp(perm(n), "r-") == 0 && strcmp(perm(n + P), "r-") == 0 && strcmp(perm(n + 2 * P), "rw") == 0);
    ERR(mprotect(n + 3 * P, 2 * P, PROT_READ), ENOMEM);
    CHECK(mprotect((void *)P, 0, PROT_READ) == 0);
    ERR(mprotect(n, -P, PROT_READ), ENOMEM);
    ERR(mprotect((void *)P, P, 0x100), EINVAL);
    ERR(mprotect(n, P, PROT_READ | PROT_GROWSDOWN), EINVAL);
    ERR(mprotect(n, P, PROT_READ | PROT_GROWSUP), EINVAL);
    ERR(mprotect(n, P, PROT_READ | PROT_GROWSDOWN | PROT_GROWSUP), EINVAL);
    CHECK(mprotect(n + 4 * P, P, PROT_READ | 8) == 0); // PROT_SEM
    CHECK(strcmp(perm(n + 4 * P), "r-") == 0);
    char *g = mmap(0, 4 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);
    CHECK(g != MAP_FAILED);
    CHECK(mprotect(g + 2 * P, P, PROT_READ | PROT_GROWSDOWN) == 0);
    CHECK(strcmp(perm(g), "r-") == 0 && strcmp(perm(g + 2 * P), "r-") == 0 && strcmp(perm(g + 3 * P), "rw") == 0);
    puts("mprotect ok");

    // No PKU: no keys to allocate; only key -1 is accepted.
    ERR(syscall(SYS_pkey_alloc, 0, 0), ENOSPC);
    ERR(syscall(SYS_pkey_alloc, 1, 0), EINVAL);
    ERR(syscall(SYS_pkey_alloc, 0, 4), EINVAL);
    ERR(syscall(SYS_pkey_free, 0), EINVAL);
    ERR(syscall(SYS_pkey_free, 1), EINVAL);
    ERR(syscall(SYS_pkey_free, -1), EINVAL);
    CHECK(syscall(SYS_pkey_mprotect, n + 5 * P, P, PROT_READ, -1) == 0);
    CHECK(strcmp(perm(n + 5 * P), "r-") == 0);
    ERR(syscall(SYS_pkey_mprotect, n + 5 * P, P, PROT_READ, 0), EINVAL);
    ERR(syscall(SYS_pkey_mprotect, n + 5 * P, P, PROT_READ, 1), EINVAL);
    ERR(syscall(SYS_pkey_mprotect, (void *)P, P, PROT_READ, 1), EINVAL);
    ERR(syscall(SYS_pkey_mprotect, n + 5 * P, P, 0x100, -1), EINVAL);
    puts("TEST PASS mseal");
    return 0;
}
