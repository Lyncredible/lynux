// Linux's number parsing on /proc/sys/vm writes: proc_dointvec's cases on
// swappiness, the five-int lowmem_reserve_ratio, every writable vm number
// entry's range by bisection (but those that allocate or reclaim:
// nr_hugepages*, min_free_kbytes), and the dirty limits' bytes/ratio pairs.
#include <errno.h>
#include <stdint.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void tryw(const char *p, const char *v) {
    char now[64] = {0};
    int fd = open(p, O_RDWR);
    ssize_t r = write(fd, v, strlen(v));
    int e = errno;
    pread(fd, now, sizeof now - 1, 0);
    now[strcspn(now, "\n")] = 0;
    close(fd);
    char vv[48];
    snprintf(vv, sizeof vv, "%s", v);
    for (char *c = vv; *c; c++)
        if (*c == '\n')
            *c = '|';
    printf("%s <- [%s]: %zd errno %d, now [%s]\n", strrchr(p, '/') + 1, vv, r, r < 0 ? e : 0, now);
}

static const char *N[] = {
    "vm/admin_reserve_kbytes",
    "vm/compact_unevictable_allowed",
    "vm/compaction_proactiveness",
    "vm/defrag_mode",
    "vm/dirty_background_bytes",
    "vm/dirty_background_ratio",
    "vm/dirty_bytes",
    "vm/dirty_expire_centisecs",
    "vm/dirty_ratio",
    "vm/dirty_writeback_centisecs",
    "vm/dirtytime_expire_seconds",
    "vm/enable_soft_offline",
    "vm/extfrag_threshold",
    "vm/hugetlb_optimize_vmemmap",
    "vm/hugetlb_shm_group",
    "vm/laptop_mode",
    "vm/legacy_va_layout",
    "vm/max_map_count",
    "vm/memory_failure_early_kill",
    "vm/memory_failure_recovery",
    "vm/min_slab_ratio",
    "vm/min_unmapped_ratio",
    "vm/mmap_min_addr",
    "vm/mmap_rnd_bits",
    "vm/mmap_rnd_compat_bits",
    "vm/movable_gigantic_pages",
    "vm/numa_stat",
    "vm/oom_dump_tasks",
    "vm/oom_kill_allocating_task",
    "vm/overcommit_kbytes",
    "vm/overcommit_memory",
    "vm/overcommit_ratio",
    "vm/page-cluster",
    "vm/page_lock_unfairness",
    "vm/panic_on_oom",
    "vm/percpu_pagelist_high_fraction",
    "vm/stat_interval",
    "vm/swappiness",
    "vm/unprivileged_userfaultfd",
    "vm/user_reserve_kbytes",
    "vm/vfs_cache_pressure",
    "vm/vfs_cache_pressure_denom",
    "vm/watermark_scale_factor",
    "vm/watermark_boost_factor",
    "vm/zone_reclaim_mode",
};
static void dread(const char *n) {
    char p[96], b[64] = {0};
    snprintf(p, sizeof p, "/proc/sys/vm/%s", n);
    int fd = open(p, O_RDONLY);
    read(fd, b, 63);
    close(fd);
    b[strcspn(b, "\n")] = 0;
    printf(" %s=%s", n, b);
}
static void dw(const char *n, const char *v) {
    char p[96];
    snprintf(p, sizeof p, "/proc/sys/vm/%s", n);
    int fd = open(p, O_WRONLY);
    ssize_t r = write(fd, v, strlen(v));
    close(fd);
    printf("%s<-%s: %s |", n, v, r > 0 ? "ok" : "E");
    dread("dirty_bytes"); dread("dirty_ratio"); dread("dirty_background_bytes"); dread("dirty_background_ratio");
    printf("\n");
}
static int fd;
static char old[128];

static void fmt(char *b, __int128 v) {
    char t[64];
    int n = 0, k = 0;
    unsigned __int128 u = v < 0 ? -v : v;
    do
        t[n++] = '0' + (int)(u % 10);
    while (u /= 10);
    if (v < 0)
        b[k++] = '-';
    while (n)
        b[k++] = t[--n];
    b[k] = 0;
}

static int ok(__int128 v) {
    char b[64];
    fmt(b, v);
    ssize_t r = pwrite(fd, b, strlen(b), 0);
    if (r > 0 && pwrite(fd, old, strlen(old), 0) < 0)
        printf("restore failed\n");
    return r > 0;
}

static void range(const char *name) {
    char p[128], a[64], b[64];
    snprintf(p, sizeof p, "/proc/sys/%s", name);
    fd = open(p, O_RDWR);
    memset(old, 0, sizeof old);
    if (fd < 0 || pread(fd, old, sizeof old - 1, 0) < 0) {
        printf("%s: unreadable\n", name);
        return;
    }
    old[strcspn(old, "\n")] = 0;
    long long cur = 0;
    sscanf(old, "%lld", &cur);
    if (!ok(cur)) {
        printf("%s: current rejected\n", name);
        close(fd);
        return;
    }
    __int128 lo = cur, hi = (__int128)1 << 64;
    if (ok(hi))
        lo = hi;
    else
        while (hi - lo > 1) {
            __int128 m = lo + (hi - lo) / 2;
            if (ok(m))
                lo = m;
            else
                hi = m;
        }
    fmt(b, lo);
    lo = -((__int128)1 << 63) - 1;
    hi = cur;
    if (ok(lo))
        hi = lo;
    else
        while (hi - lo > 1) {
            __int128 m = lo + (hi - lo) / 2;
            if (ok(m))
                hi = m;
            else
                lo = m;
        }
    fmt(a, hi);
    printf("%s: %s..%s\n", name, a, b);
    close(fd);
}

int main(void) {
    const char *p = "/proc/sys/vm/swappiness";
    const char *v[] = {"007\n", "+5\n", "-0\n", "2147483647\n", "2147483648\n", "-2147483648\n",
                       "-2147483649\n", "99999999999999999999\n", "0x10\n", "  12  \n", "5 6\n", "5\n6\n",
                       "1a\n", "", "\n", "-\n", "4294967295\n", "010\n", "08\n", "0X1f\n", "-0x10\n", "1"};
    for (int i = 0; i < 22; i++)
        tryw(p, v[i]);
    const char *q = "/proc/sys/vm/lowmem_reserve_ratio";
    // A bad value after good ones: Linux stores those and fails.
    const char *w[] = {"1 2\n", "01 02 03 04\n", "1 2 3 4 5\n", "2 3 x\n", "5 -1\n", "4 4 1 7\n"};
    for (int i = 0; i < 6; i++)
        tryw(q, w[i]);
    for (unsigned i = 0; i < sizeof N / sizeof *N; i++)
        range(N[i]);
    const char *dv[] = {"1", "4095", "4096", "8191", "8192", "0", "18446744073709551615", "-1"};
    for (int i = 0; i < 8; i++) dw("dirty_bytes", dv[i]);
    dw("dirty_ratio", "20");
    for (int i = 0; i < 8; i++) dw("dirty_background_bytes", dv[i]);
    dw("dirty_background_ratio", "10");
    dw("dirty_ratio", "0");
    dw("dirty_bytes", "0");
    dw("dirty_ratio", "20");
    // Same value again: the ratio stays zero only for dirty_bytes.
    dw("dirty_bytes", "8192");
    dw("dirty_bytes", "8192");
    dw("dirty_ratio", "0");
    dw("dirty_ratio", "20");
    dw("dirty_background_bytes", "4096");
    dw("dirty_background_ratio", "0");
    dw("dirty_background_bytes", "4096");
    dw("dirty_background_ratio", "10");
    // Writes past position 0 to the entries whose defaults read as
    // nothing: numbers still, so ignored (sysctl_writes_strict 1).
    const char *pos[] = {"memfd_noexec", "drop_caches", "compact_memory"};
    for (int i = 0; i < 3; i++) {
        char p[96], b[16] = {0};
        snprintf(p, sizeof p, "/proc/sys/vm/%s", pos[i]);
        int f = open(p, i ? O_WRONLY : O_RDWR);
        ssize_t r = pwrite(f, "1", 1, 1);
        printf("%s pwrite at 1: %zd", pos[i], r);
        if (!i && pread(f, b, sizeof b - 1, 0) > 0)
            printf(", now %c", b[0]);
        printf("\n");
        close(f);
    }
    // compact_memory stores any int, then refuses all but 1, also on a
    // write past position 0 (which keeps the stored value).
    const char *cm[][2] = {{"0", "0"}, {"1", "0"}, {"0", "1"}, {"1", "1"}, {"5", "0"}, {"1", "1"}, {"1", "0"}};
    int cf = open("/proc/sys/vm/compact_memory", O_WRONLY);
    for (int i = 0; i < 7; i++) {
        ssize_t r = pwrite(cf, cm[i][0], 1, cm[i][1][0] - '0');
        printf("compact_memory <- %s at %s: %zd errno %d\n", cm[i][0], cm[i][1], r, r < 0 ? errno : 0);
    }
    close(cf);
    printf("TEST PASS vmint\n");
    return 0;
}
