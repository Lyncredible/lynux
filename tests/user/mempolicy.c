// NUMA memory policy syscalls on a one-node machine.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

#define BIND 2
#define STATIC (1 << 15)
#define RELATIVE (1 << 14)
#define BALANCING (1 << 13)

static int mode;
static unsigned long mask[16];

static long get(unsigned long maxnode, void *addr, int flags) {
    mode = -9;
    memset(mask, 0xa5, sizeof mask);
    return syscall(SYS_get_mempolicy, &mode, mask, maxnode, addr, flags);
}

static long set(int m, unsigned long *nodes, unsigned long maxnode) {
    return syscall(SYS_set_mempolicy, m, nodes, maxnode);
}

static long mbind(void *a, unsigned long len, int m, unsigned long *nodes, unsigned long flags) {
    return syscall(SYS_mbind, a, len, m, nodes, 64, flags);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    unsigned long one = 1, two = 2, three = 3, zero = 0, high[17] = {0};
    high[1] = 1; // node 64

    // get_mempolicy
    CHECK(get(64, 0, 0) == 0 && mode == 0 && mask[0] == 0);
    ERR(get(0, 0, 0), EINVAL);
    CHECK(get(1, 0, 0) == 0 && mask[0] == 0xa5a5a5a5a5a5a5a5);
    CHECK(get(65, 0, 0) == 0 && mask[0] == 0 && mask[1] == 0xa5a5a5a5a5a5a5a5);
    CHECK(get(66, 0, 0) == 0 && mask[1] == 0);
    ERR(get(1 << 20, 0, 0), EINVAL);
    CHECK(get(64, 0, 4) == 0 && mode == 0 && mask[0] == 1);
    ERR(get(64, 0, 1), EINVAL);
    ERR(get(64, 0, 8), EINVAL);
    ERR(get(64, (void *)4096, 0), EINVAL);
    ERR(get(64, 0, 6), EINVAL);
    ERR(syscall(SYS_get_mempolicy, 8, mask, 64, 0, 0), EFAULT);
    CHECK(syscall(SYS_get_mempolicy, 0, 0, 0, 0, 0) == 0);
    puts("get ok");

    // set_mempolicy
    CHECK(set(BIND, &one, 64) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == BIND && mask[0] == 1);
    CHECK(set(BIND, &three, 64) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == BIND && mask[0] == 1);
    ERR(set(BIND, &two, 64), EINVAL);
    ERR(set(BIND, &zero, 64), EINVAL);
    ERR(set(BIND, &one, 1), EINVAL);
    CHECK(set(BIND, &one, 2) == 0);
    ERR(set(BIND, high, 1025), EINVAL);
    ERR(set(BIND, &one, 1L << 40), EINVAL);
    ERR(set(BIND, (unsigned long *)8, 64), EFAULT);
    ERR(set(0, &one, 64), EINVAL);
    ERR(set(0, high, 1025), EINVAL);
    ERR(set(0, &one, 0), EINVAL);
    CHECK(set(0, 0, 0) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == 0 && mask[0] == 0);
    CHECK(set(1, &zero, 64) == 0); // preferred, no nodes: local
    CHECK(get(64, 0, 0) == 0 && mode == 4 && mask[0] == 0);
    CHECK(set(1, &one, 64) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == 1 && mask[0] == 1);
    ERR(get(64, 0, 1), EINVAL);
    CHECK(set(3, &one, 64) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == 3 && mask[0] == 1);
    CHECK(get(64, 0, 1) == 0 && mode == 0); // next interleave node
    CHECK(set(4, 0, 0) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == 4 && mask[0] == 0);
    ERR(set(4, &one, 64), EINVAL);
    ERR(set(4 | STATIC, 0, 0), EINVAL);
    ERR(set(1 | STATIC, &zero, 64), EINVAL);
    CHECK(set(5, &one, 64) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == 5 && mask[0] == 1);
    CHECK(set(6, &one, 64) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == 6 && mask[0] == 1);
    ERR(set(7, &one, 64), EINVAL);
    ERR(set(-1, &one, 64), EINVAL);
    CHECK(set(BIND | STATIC, &three, 64) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == (BIND | STATIC) && mask[0] == 3);
    CHECK(set(BIND | RELATIVE, high, 1025) == 0);
    CHECK(get(1024, 0, 0) == 0 && mode == (BIND | RELATIVE) && mask[0] == 0 && mask[1] == 0);
    ERR(set(BIND | STATIC | RELATIVE, &one, 64), EINVAL);
    CHECK(set(BIND | BALANCING, &one, 64) == 0);
    CHECK(set(5 | BALANCING, &one, 64) == 0);
    CHECK(get(64, 0, 0) == 0 && mode == (5 | BALANCING));
    ERR(set(3 | BALANCING, &one, 64), EINVAL);
    // Inherited by fork.
    int pid = fork();
    if (!pid)
        _exit(get(64, 0, 0) == 0 && mode == (5 | BALANCING) ? 0 : 1);
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && st == 0);
    CHECK(set(0, 0, 0) == 0);
    puts("set ok");

    // mbind
    char *r = mmap(0, 16 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(r != MAP_FAILED);
    CHECK(mbind(r + 4096, 2 * 4096, BIND, &one, 0) == 0);
    for (int i = 0; i < 4; i++)
        CHECK(get(64, r + i * 4096, 2) == 0 && mode == (i == 1 || i == 2 ? BIND : 0) && mask[0] == (i == 1 || i == 2));
    CHECK(mbind(r + 4096, 4096, 0, 0, 0) == 0);
    CHECK(get(64, r + 4096, 2) == 0 && mode == 0);
    CHECK(get(64, r + 2 * 4096, 2) == 0 && mode == BIND);
    ERR(get(64, (void *)8, 2), EFAULT);
    ERR(get(64, r, 0), EINVAL);
    ERR(mbind(r + 1, 4096, BIND, &one, 0), EINVAL);
    ERR(mbind((void *)4096, 4096, BIND, &one, 0), EFAULT);
    CHECK(mbind(r, 0, BIND, &two, 0) == 0);
    CHECK(mbind(r, 4096, BIND, &one, 1) == 0);
    CHECK(mbind(r, 4096, BIND, &one, 2) == 0);
    CHECK(mbind(r, 4096, BIND, &one, 4) == 0);
    ERR(mbind(r, 4096, BIND, &one, 8), EINVAL);
    ERR(mbind(r, 4096, BIND, &two, 0), EINVAL);
    ERR(mbind(r, 4096, 0, &one, 0), EINVAL);
    ERR(mbind(r, 4096, 0, (unsigned long *)8, 0), EFAULT);
    ERR(mbind(r, -4096L, BIND, &one, 0), EINVAL);
    // A hole anywhere in the range: EFAULT, nothing changed.
    CHECK(munmap(r + 8 * 4096, 4096) == 0);
    ERR(mbind(r + 6 * 4096, 4 * 4096, 3, &one, 0), EFAULT);
    ERR(mbind(r + 7 * 4096, 2 * 4096, 3, &one, 0), EFAULT);
    ERR(mbind(r + 8 * 4096, 2 * 4096, 3, &one, 0), EFAULT);
    CHECK(get(64, r + 7 * 4096, 2) == 0 && mode == 0);
    CHECK(get(64, r + 9 * 4096, 2) == 0 && mode == 0);
    // MPOL_F_NODE|MPOL_F_ADDR faults the page in.
    unsigned char vec;
    CHECK(mincore(r + 5 * 4096, 4096, &vec) == 0 && !(vec & 1));
    CHECK(get(64, r + 5 * 4096, 3) == 0 && mode == 0);
    CHECK(mincore(r + 5 * 4096, 4096, &vec) == 0 && (vec & 1));
    // The policy splits the mapping.
    char maps[4096] = {0};
    FILE *f = fopen("/proc/self/maps", "r");
    CHECK(f && fread(maps, 1, sizeof maps - 1, f) > 0);
    fclose(f);
    char line[64];
    snprintf(line, sizeof line, "%lx-%lx ", (unsigned long)(r + 4096), (unsigned long)(r + 3 * 4096));
    CHECK(strstr(maps, line) == 0); // [r+1p, r+2p) default, [r+2p, r+3p) bind
    snprintf(line, sizeof line, "%lx-%lx ", (unsigned long)(r + 2 * 4096), (unsigned long)(r + 3 * 4096));
    CHECK(strstr(maps, line));
    puts("mbind ok");

    // set_mempolicy_home_node
    ERR(syscall(450, r + 10 * 4096, 4096, 0, 0), ENOENT);
    CHECK(syscall(450, r, 0, 0, 0) == 0);
    ERR(syscall(450, r + 1, 4096, 0, 0), EINVAL);
    ERR(syscall(450, r, 4096, 0, 1), EINVAL);
    ERR(syscall(450, r, 4096, 5, 0), EINVAL);
    CHECK(syscall(450, r, 4 * 4096, 0, 0) == 0);
    CHECK(mbind(r + 10 * 4096, 4096, 3, &one, 0) == 0);
    ERR(syscall(450, r + 10 * 4096, 4096, 0, 0), EOPNOTSUPP);
    puts("home_node ok");

    // migrate_pages, move_pages
    CHECK(syscall(SYS_migrate_pages, 0, 64, &one, &one) == 0);
    CHECK(syscall(SYS_migrate_pages, 0, 64, &zero, &three) == 0);
    ERR(syscall(SYS_migrate_pages, 0, 64, &one, &zero), EINVAL);
    ERR(syscall(SYS_migrate_pages, 0, 64, &one, &two), EINVAL);
    ERR(syscall(SYS_migrate_pages, 0, 64, (unsigned long *)8, &one), EFAULT);
    ERR(syscall(SYS_migrate_pages, 99999, 64, &one, &one), ESRCH);
    CHECK(syscall(SYS_migrate_pages, 1, 64, &one, &one) == 0);
    r[0] = 1;
    void *pages[3] = {r, r + 6 * 4096, (void *)8};
    int status[3] = {9, 9, 9}, nodes[3] = {0, 0, 0};
    CHECK(syscall(SYS_move_pages, 0, 3, pages, 0, status, 0) == 0);
    CHECK(status[0] == 0 && status[1] == -ENOENT && status[2] == -EFAULT);
    memset(status, 9, sizeof status);
    CHECK(syscall(SYS_move_pages, 0, 3, pages, nodes, status, 0) == 0);
    CHECK(status[0] == 0 && status[1] == -ENOENT && status[2] == -EFAULT);
    nodes[0] = 1;
    ERR(syscall(SYS_move_pages, 0, 1, pages, nodes, status, 0), ENODEV);
    nodes[0] = -1;
    ERR(syscall(SYS_move_pages, 0, 1, pages, nodes, status, 0), ENODEV);
    ERR(syscall(SYS_move_pages, 0, 1, pages, 0, status, 8), EINVAL);
    ERR(syscall(SYS_move_pages, 99999, 1, pages, 0, status, 0), ESRCH);
    ERR(syscall(SYS_move_pages, 0, 1, pages, 0, 0, 0), EFAULT);
    CHECK(syscall(SYS_move_pages, 0, 0, 0, 0, 0, 0) == 0);
    puts("TEST PASS mempolicy");
    return 0;
}
