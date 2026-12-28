// Addresses and lengths at and past the end of user memory, and sums that wrap.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#define TOP 0x800000000000ul
#define P 0x200000000ul // above any heap
typedef unsigned long ul;
static int shm, uffd; static char buf[16];
static long c_mmap(ul a, ul l) { return syscall(SYS_mmap, a, l, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0); }
static long c_norep(ul a, ul l) { return syscall(SYS_mmap, a, l, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE, -1, 0); }
static long c_hint(ul a, ul l) { return l > TOP / 2 || !l ? syscall(SYS_mmap, a, l, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0) : syscall(SYS_mmap, a, l, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0) == a; }
static long c_huge(ul a, ul l) { return syscall(SYS_mmap, a & -0x200000ul, l, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_HUGETLB, -1, 0); }
static long c_grow(ul a, ul l) { return syscall(SYS_mmap, a, l, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_GROWSDOWN | MAP_NORESERVE, -1, 0); }
static long c_file(ul a, ul l) { return syscall(SYS_mmap, P, 4096, 1, MAP_PRIVATE | MAP_FIXED, 3, a); }
static long c_munmap(ul a, ul l) { return syscall(SYS_munmap, a, l); }
static long c_mprotect(ul a, ul l) { return syscall(SYS_mprotect, a, l, 3); }
static long c_pkey(ul a, ul l) { return syscall(SYS_pkey_mprotect, a, l, 3, -1); }
static long c_normal(ul a, ul l) { return syscall(SYS_madvise, a, l, MADV_NORMAL); }
static long c_dontneed(ul a, ul l) { return syscall(SYS_madvise, a, l, MADV_DONTNEED); }
static long c_free(ul a, ul l) { return syscall(SYS_madvise, a, l, MADV_FREE); }
static long c_willneed(ul a, ul l) { return syscall(SYS_madvise, a, l, MADV_WILLNEED); }
static long c_populate(ul a, ul l) { return syscall(SYS_madvise, a, l, MADV_POPULATE_READ); }
static long c_dontfork(ul a, ul l) { return syscall(SYS_madvise, a, l, MADV_DONTFORK); }
static long c_cold(ul a, ul l) { return syscall(SYS_madvise, a, l, MADV_COLD); }
static long c_remove(ul a, ul l) { return syscall(SYS_madvise, a, l, MADV_REMOVE); }
static long c_guard(ul a, ul l) { return syscall(SYS_madvise, a, l, 102); }
static long c_mlock(ul a, ul l) { return syscall(SYS_mlock, a, l); }
static long c_mlock2(ul a, ul l) { return syscall(SYS_mlock2, a, l, 1); }
static long c_munlock(ul a, ul l) { return syscall(SYS_munlock, a, l); }
static long c_msync(ul a, ul l) { return syscall(SYS_msync, a, l, MS_ASYNC); }
static long c_mincore(ul a, ul l) { return syscall(SYS_mincore, a, l, l > 65536 ? 0 : buf); }
static long c_mseal(ul a, ul l) { return syscall(462, a, l, 0); }
static long c_mbind(ul a, ul l) { return syscall(SYS_mbind, a, l, 0, 0, 0, 0); }
static long c_home(ul a, ul l) { return syscall(450, a, l, 0, 0); }
static long c_shrink(ul a, ul l) { return syscall(SYS_mremap, a, l, 4096, 0); }
static long c_grown(ul a, ul l) { return syscall(SYS_mremap, P, 4096, l, 0); }
static long c_maymove(ul a, ul l) { return syscall(SYS_mremap, a, l, 8192, MREMAP_MAYMOVE); }
static long c_moveto(ul a, ul l) { return syscall(SYS_mremap, P, 4096, l, MREMAP_MAYMOVE | MREMAP_FIXED, a); }
static long c_movefrom(ul a, ul l) { return syscall(SYS_mremap, a, l, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, 0x300000000); }
static long c_keep(ul a, ul l) { return syscall(SYS_mremap, a, l, l, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0); }
static long c_remapfile(ul a, ul l) { return syscall(SYS_remap_file_pages, a, l, 0, 0, 0); }
static long c_shmat(ul a, ul l) { return syscall(SYS_shmat, shm, a, 0); }
static long c_shmre(ul a, ul l) { return syscall(SYS_shmat, shm, a, SHM_REMAP); }
static long c_shmdt(ul a, ul l) { return syscall(SYS_shmdt, a); }
static long c_name(ul a, ul l) { return prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, a, l, "x"); }
static long c_vmread(ul a, ul l) { struct iovec i = {buf, 16}, r = {(void *)a, l}; return syscall(SYS_process_vm_readv, getpid(), &i, 1, &r, 1, 0); }
static long c_padvise(ul a, ul l) { struct iovec r = {(void *)a, l}; return syscall(SYS_process_madvise, -10000 /* PIDFD_SELF_THREAD */, &r, 1, MADV_COLD, 0); }
static long c_register(ul a, ul l) { struct uffdio_register r = {{a, l}, UFFDIO_REGISTER_MODE_MISSING}; return ioctl(uffd, UFFDIO_REGISTER, &r); }
static long c_unregister(ul a, ul l) { struct uffdio_range r = {a, l}; return ioctl(uffd, UFFDIO_UNREGISTER, &r); }
static long c_wake(ul a, ul l) { struct uffdio_range r = {a, l}; return ioctl(uffd, UFFDIO_WAKE, &r); }
static long c_zero(ul a, ul l) { struct uffdio_zeropage r = {{a, l}}; return ioctl(uffd, UFFDIO_ZEROPAGE, &r); }
static long c_copy(ul a, ul l) { struct uffdio_copy r = {a, P, l}; return ioctl(uffd, UFFDIO_COPY, &r); }
static long c_read(ul a, ul l) { return syscall(SYS_read, 3, a, l); }
static long c_futex(ul a, ul l) { return syscall(SYS_futex, a, 1, 1); }
static long c_move(ul a, ul l) { int s = 99; ul v = a; long r = syscall(SYS_move_pages, 0, 1, &v, 0, &s, 0); return r ? r : (errno = -s, s < 0 ? -1 : s); }
static long c_policy(ul a, ul l) { int m; return syscall(SYS_get_mempolicy, &m, 0, 0, a, 2); }
static long c_brk(ul a, ul l) { return a < TOP / 2 ? 0 : syscall(SYS_brk, a) == a; }
#define C(x) {#x, c_##x}
static const struct { const char *n; long (*f)(ul, ul); } call[] = {C(mmap), C(norep), C(hint), C(huge), C(grow), C(file), C(munmap), C(mprotect), C(pkey), C(normal), C(dontneed), C(free), C(willneed), C(populate), C(dontfork), C(cold), C(remove), C(guard), C(mlock), C(mlock2), C(munlock), C(msync), C(mincore), C(mseal), C(mbind), C(home), C(shrink), C(grown), C(maymove), C(moveto), C(movefrom), C(keep), C(remapfile), C(shmat), C(shmre), C(shmdt), C(name), C(vmread), C(padvise), C(register), C(unregister), C(wake), C(zero), C(copy), C(read), C(futex), C(move), C(policy), C(brk)};
static const struct { ul a, l; } at[] = {
    {-4096ul, 4096}, {-4096ul, 8192}, {-4096ul, 0}, {-8192ul, 4096}, {TOP, 4096}, {TOP - 4096, 4096}, {TOP - 4096, 8192}, {TOP - 8192, 8192}, {TOP - 8192, -4096ul},
    {1ul << 63, 4096}, {1ul << 63, 1ul << 63}, {P, -4096ul}, {P, -4095ul}, {P, -1ul}, {P, -P}, {P, -P + 4096}, {P, TOP}, {P, TOP - P + 4096}, {P, 1ul << 63}, {P + 5, -4096ul}, {P, 0}, {P, 1ul << 45}};
int main(int c, char **v) {
    setvbuf(stdout, 0, _IOLBF, 0); int st; shm = shmget(IPC_PRIVATE, 8192, 0777 | IPC_CREAT); mkdir("/tmp", 0777); close(3); open("/tmp/farmem", 02 | 0100, 0666); ftruncate(3, 8192);
    for (int i = 0; i < sizeof call / sizeof *call; i++) {
        printf("case: %s\n ", call[i].n);
        for (int j = 0; j < sizeof at / sizeof *at; j++) {
            // What it would discard first depends on where the stack is.
            if ((call[i].f == c_dontneed || call[i].f == c_free || call[i].f == c_guard) && at[j].a == P && (at[j].l == TOP || at[j].l == TOP - P + 4096 || at[j].l == 1ul << 63)) { printf(" -"); continue; }
            fflush(stdout); int k = fork(); if (!k) {
                mmap((void *)P, 16384, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); memset((void *)P, 1, 8192);
                uffd = syscall(SYS_userfaultfd, UFFD_USER_MODE_ONLY); struct uffdio_api u = {UFFD_API}; ioctl(uffd, UFFDIO_API, &u);
                errno = 0; long r = call[i].f(at[j].a, at[j].l); if (r == -1) printf(" %s", strerrorname_np(errno)); else if (r > 4096 || r < 0) printf(" %s", r == at[j].a ? "there" : "elsewhere"); else printf(" %ld", r); fflush(stdout), _exit(0);
            }
            waitpid(k, &st, 0); if (WIFSIGNALED(st)) printf(" signal-%d", WTERMSIG(st));
        }
        puts("");
    }
    puts("case: at the last page"), fflush(stdout); int k = fork(); if (!k) {
        char *e = (char *)TOP - 8192; ul b = 1ul << 46; printf("  mmap %s\n", mmap(e, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == e ? "ok" : strerrorname_np(errno));
        static const struct { ul n; int f; } g[] = {{8192, 0}, {1ul << 30, 0}, {1ul << 46, 0}, {8192, 1}};
        for (int i = 0; i < 4; i++) { ul r = syscall(SYS_mremap, e, 4096, g[i].n, g[i].f, 0); printf("  grown to %lx%s: %s\n", g[i].n, g[i].f ? ", may move" : "", r == -1 ? strerrorname_np(errno) : r == (ul)e ? "in place" : "moved"); }
        printf("  mmap up to it %s\n", mmap(e, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == e ? "ok" : strerrorname_np(errno));
        printf("  populate past it %s\n", madvise(e, 8192, MADV_POPULATE_WRITE) ? strerrorname_np(errno) : "ok"); printf("  mincore past it %s\n", mincore(e, 8192, (void *)buf) ? strerrorname_np(errno) : "ok");
        printf("  stored %d\n", *(int *)e = 5), fflush(stdout), _exit(0);
    }
    waitpid(k, &st, 0), printf("  status %x\n", st);
    shmctl(shm, IPC_RMID, 0); puts("TEST PASS farmem"); return 0;
}
