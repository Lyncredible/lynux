// bpf(2) maps: create validation, element ops and flags, iteration,
// freeze, queue/stack, object info, fdinfo, mmap of an array map.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static long bpf(int cmd, union bpf_attr *a, unsigned sz) { return syscall(SYS_bpf, cmd, a, sz); }
static void res(const char *w, long r) { printf("%s: %ld %s\n", w, r, r < 0 ? strerrorname_np(errno) : ""); }
static int mk(unsigned type, unsigned ks, unsigned vs, unsigned max, unsigned flags) {
    union bpf_attr a = {0};
    a.map_type = type;
    a.key_size = ks;
    a.value_size = vs;
    a.max_entries = max;
    a.map_flags = flags;
    strcpy(a.map_name, "probe_map");
    return bpf(BPF_MAP_CREATE, &a, sizeof a);
}
static long elem(int cmd, int fd, void *k, void *v, unsigned long fl) {
    union bpf_attr a = {0};
    a.map_fd = fd;
    a.key = (unsigned long)k;
    a.value = (unsigned long)v;
    a.flags = fl;
    return bpf(cmd, &a, sizeof a);
}
static int cmp(const void *a, const void *b) { return *(int *)a - *(int *)b; }
static void fdinfo(int fd) {
    char p[64], b[1024];
    snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
    int f = open(p, O_RDONLY);
    int n = read(f, b, sizeof b - 1);
    close(f);
    b[n > 0 ? n : 0] = 0;
    for (char *l = strtok(b, "\n"); l; l = strtok(0, "\n"))
        if (!strncmp(l, "map_type", 8) || !strncmp(l, "key_size", 8) || !strncmp(l, "value_size", 10) || !strncmp(l, "max_entries", 11) ||
            !strncmp(l, "map_flags", 9) || !strncmp(l, "frozen", 6))
            printf("fdinfo %s\n", l);
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    n = readlink(p, b, sizeof b);
    printf("link %.*s\n", n, b);
}

int main(void) {
    printf("first\n");
    res("create bad type", mk(9999, 4, 4, 4, 0));
    res("create key 0", mk(BPF_MAP_TYPE_HASH, 0, 4, 4, 0));
    res("create value 0", mk(BPF_MAP_TYPE_HASH, 4, 0, 4, 0));
    res("create max 0", mk(BPF_MAP_TYPE_HASH, 4, 4, 0, 0));
    res("create array key 8", mk(BPF_MAP_TYPE_ARRAY, 8, 4, 4, 0));
    res("create bad flags", mk(BPF_MAP_TYPE_HASH, 4, 4, 4, 1u << 30));
    res("create array no_prealloc", mk(BPF_MAP_TYPE_ARRAY, 4, 4, 4, BPF_F_NO_PREALLOC));
    union bpf_attr big[2];
    memset(big, 0, sizeof big);
    big[0].map_type = BPF_MAP_TYPE_ARRAY;
    big[0].key_size = 4;
    big[0].value_size = 4;
    big[0].max_entries = 1;
    ((char *)big)[sizeof big - 1] = 1;
    res("create nonzero tail", bpf(BPF_MAP_CREATE, big, sizeof big));
    ((char *)big)[sizeof big - 1] = 0;
    long r = bpf(BPF_MAP_CREATE, big, sizeof big);
    res("create zero tail", r >= 0 ? 0 : r);
    res("bad cmd", bpf(9999, big, sizeof big));
    res("bad attr ptr", syscall(SYS_bpf, BPF_MAP_CREATE, 8, 72));

    // Array.
    int a = mk(BPF_MAP_TYPE_ARRAY, 4, 8, 4, 0);
    printf("array fd ok %d\n", a > 2);
    unsigned k = 1;
    unsigned long v = 0x1111, out = 0;
    res("array update", elem(BPF_MAP_UPDATE_ELEM, a, &k, &v, BPF_ANY));
    res("array update noexist", elem(BPF_MAP_UPDATE_ELEM, a, &k, &v, BPF_NOEXIST));
    res("array update exist", elem(BPF_MAP_UPDATE_ELEM, a, &k, &v, BPF_EXIST));
    res("array update bad flag", elem(BPF_MAP_UPDATE_ELEM, a, &k, &v, 7));
    k = 4;
    res("array update oob", elem(BPF_MAP_UPDATE_ELEM, a, &k, &v, BPF_ANY));
    res("array lookup oob", elem(BPF_MAP_LOOKUP_ELEM, a, &k, &out, 0));
    k = 1;
    res("array lookup", elem(BPF_MAP_LOOKUP_ELEM, a, &k, &out, 0));
    printf("value %lx\n", out);
    k = 2;
    elem(BPF_MAP_LOOKUP_ELEM, a, &k, &out, 0);
    printf("unset value %lx\n", out);
    res("array delete", elem(BPF_MAP_DELETE_ELEM, a, &k, 0, 0));
    unsigned nk = 99;
    res("array next null", elem(BPF_MAP_GET_NEXT_KEY, a, 0, &nk, 0));
    printf("next %u\n", nk);
    k = 2;
    elem(BPF_MAP_GET_NEXT_KEY, a, &k, &nk, 0);
    printf("next of 2: %u\n", nk);
    k = 3;
    res("array next last", elem(BPF_MAP_GET_NEXT_KEY, a, &k, &nk, 0));
    k = 50;
    res("array next oob", elem(BPF_MAP_GET_NEXT_KEY, a, &k, &nk, 0));
    printf("next of 50: %u\n", nk);
    res("lookup bad key ptr", elem(BPF_MAP_LOOKUP_ELEM, a, (void *)8, &out, 0));
    res("lookup not a map", elem(BPF_MAP_LOOKUP_ELEM, 0, &k, &out, 0));
    res("lookup bad fd", elem(BPF_MAP_LOOKUP_ELEM, 999, &k, &out, 0));
    fdinfo(a);

    // Object info.
    // Room past this header's struct: the kernel reports its own size.
    union { struct bpf_map_info s; char pad[512]; } info_u;
    struct bpf_map_info *infop = &info_u.s;
    memset(&info_u, 0, sizeof info_u);
    union bpf_attr ia = {0};
    ia.info.bpf_fd = a;
    ia.info.info_len = sizeof info_u;
    ia.info.info = (unsigned long)infop;
    res("info", bpf(BPF_OBJ_GET_INFO_BY_FD, &ia, sizeof ia));
    printf("info len %u type %u id>0 %d key %u value %u max %u flags %x name %s\n", ia.info.info_len, infop->type, infop->id > 0,
           infop->key_size, infop->value_size, infop->max_entries, infop->map_flags, infop->name);
    ia.info.info_len = 8;
    memset(&info_u, 0, sizeof info_u);
    bpf(BPF_OBJ_GET_INFO_BY_FD, &ia, sizeof ia);
    printf("info short len %u key %u\n", ia.info.info_len, infop->key_size);

    // Freeze: syscall writes refused.
    union bpf_attr fa = {0};
    fa.map_fd = a;
    res("freeze", bpf(BPF_MAP_FREEZE, &fa, sizeof fa));
    res("freeze again", bpf(BPF_MAP_FREEZE, &fa, sizeof fa));
    k = 0;
    res("update frozen", elem(BPF_MAP_UPDATE_ELEM, a, &k, &v, BPF_ANY));
    res("lookup frozen", elem(BPF_MAP_LOOKUP_ELEM, a, &k, &out, 0));
    fdinfo(a);

    // Hash.
    int h = mk(BPF_MAP_TYPE_HASH, 4, 4, 3, 0);
    unsigned hv;
    for (unsigned i = 10; i < 14; i++) {
        hv = i * 100;
        char w[32];
        snprintf(w, sizeof w, "hash insert %u", i);
        res(w, elem(BPF_MAP_UPDATE_ELEM, h, &i, &hv, BPF_ANY));
    }
    k = 10;
    hv = 7;
    res("hash noexist present", elem(BPF_MAP_UPDATE_ELEM, h, &k, &hv, BPF_NOEXIST));
    res("hash exist present", elem(BPF_MAP_UPDATE_ELEM, h, &k, &hv, BPF_EXIST));
    k = 20;
    res("hash exist absent", elem(BPF_MAP_UPDATE_ELEM, h, &k, &hv, BPF_EXIST));
    res("hash lookup absent", elem(BPF_MAP_LOOKUP_ELEM, h, &k, &hv, 0));
    res("hash delete absent", elem(BPF_MAP_DELETE_ELEM, h, &k, 0, 0));
    int keys[8], n = 0;
    unsigned *prev = 0, cur;
    while (elem(BPF_MAP_GET_NEXT_KEY, h, prev, &cur, 0) == 0 && n < 8) {
        keys[n++] = cur;
        prev = (unsigned *)&keys[n - 1];
    }
    printf("iter end %s\n", strerrorname_np(errno));
    qsort(keys, n, sizeof *keys, cmp);
    printf("hash keys %d:", n);
    for (int i = 0; i < n; i++)
        printf(" %d", keys[i]);
    printf("\n");
    k = 99;
    res("hash next of absent", elem(BPF_MAP_GET_NEXT_KEY, h, &k, &cur, 0));
    k = 10;
    elem(BPF_MAP_LOOKUP_ELEM, h, &k, &hv, 0);
    printf("hash 10 = %u\n", hv);
    res("hash lookup_and_delete", elem(BPF_MAP_LOOKUP_AND_DELETE_ELEM, h, &k, &hv, 0));
    printf("got %u\n", hv);
    res("hash lookup deleted", elem(BPF_MAP_LOOKUP_ELEM, h, &k, &hv, 0));
    k = 11;
    res("hash delete", elem(BPF_MAP_DELETE_ELEM, h, &k, 0, 0));
    k = 30;
    res("hash insert after delete", elem(BPF_MAP_UPDATE_ELEM, h, &k, &hv, BPF_ANY));

    // Queue and stack: no key.
    int q = mk(BPF_MAP_TYPE_QUEUE, 0, 4, 2, 0);
    int st = mk(BPF_MAP_TYPE_STACK, 0, 4, 2, 0);
    res("queue key 4", mk(BPF_MAP_TYPE_QUEUE, 4, 4, 2, 0));
    for (unsigned i = 1; i <= 3; i++) {
        char w[32];
        snprintf(w, sizeof w, "push %u", i);
        res(w, elem(BPF_MAP_UPDATE_ELEM, q, 0, &i, BPF_ANY));
        elem(BPF_MAP_UPDATE_ELEM, st, 0, &i, BPF_ANY);
    }
    res("push exist", elem(BPF_MAP_UPDATE_ELEM, q, 0, &k, BPF_EXIST));
    unsigned i3 = 3;
    res("queue push overwrite", elem(BPF_MAP_UPDATE_ELEM, q, 0, &i3, BPF_EXIST));
    unsigned pv;
    res("peek", elem(BPF_MAP_LOOKUP_ELEM, q, 0, &pv, 0));
    printf("peek %u\n", pv);
    for (int i = 0; i < 3; i++) {
        pv = 0;
        long r1 = elem(BPF_MAP_LOOKUP_AND_DELETE_ELEM, q, 0, &pv, 0);
        printf("queue pop %ld %s %u\n", r1, r1 ? strerrorname_np(errno) : "", pv);
        pv = 0;
        r1 = elem(BPF_MAP_LOOKUP_AND_DELETE_ELEM, st, 0, &pv, 0);
        printf("stack pop %ld %s %u\n", r1, r1 ? strerrorname_np(errno) : "", pv);
    }
    res("queue delete", elem(BPF_MAP_DELETE_ELEM, q, 0, 0, 0));
    res("queue next key", elem(BPF_MAP_GET_NEXT_KEY, q, 0, &pv, 0));

    // mmap of an array map.
    int m = mk(BPF_MAP_TYPE_ARRAY, 4, 4, 1024, BPF_F_MMAPABLE);
    unsigned *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, m, 0);
    printf("mmap ok %d\n", p != MAP_FAILED);
    p[5] = 0xabcd;
    k = 5;
    elem(BPF_MAP_LOOKUP_ELEM, m, &k, &pv, 0);
    printf("via syscall %x\n", pv);
    pv = 0x1234;
    k = 6;
    elem(BPF_MAP_UPDATE_ELEM, m, &k, &pv, BPF_ANY);
    printf("via map %x\n", p[6]);
    res("mmap not mmapable", mmap(0, 4096, PROT_READ, MAP_SHARED, a, 0) == MAP_FAILED ? -1 : 0);
    res("mmap too big", mmap(0, 8192, PROT_READ, MAP_SHARED, m, 0) == MAP_FAILED ? -1 : 0);
    res("mmap private", mmap(0, 4096, PROT_READ, MAP_PRIVATE, m, 0) == MAP_FAILED ? -1 : 0);
    res("freeze mapped writable", bpf(BPF_MAP_FREEZE, &(union bpf_attr){.map_fd = m}, sizeof(union bpf_attr)));


    // IDs: walk to our array map, reopen it read-only and write-only.
    union bpf_attr ida = {0};
    unsigned found = 0, cnt = 0;
    ia.info.bpf_fd = a;
    ia.info.info_len = sizeof info_u;
    bpf(BPF_OBJ_GET_INFO_BY_FD, &ia, sizeof ia);
    while (bpf(BPF_MAP_GET_NEXT_ID, &ida, sizeof ida) == 0) {
        cnt++;
        if (ida.next_id == infop->id)
            found = 1;
        ida.start_id = ida.next_id;
    }
    printf("next_id end %s found %u live>=5 %d\n", strerrorname_np(errno), found, cnt >= 5);
    union bpf_attr ga = {0};
    ga.map_id = infop->id;
    ga.open_flags = BPF_F_RDONLY;
    int ro = bpf(BPF_MAP_GET_FD_BY_ID, &ga, sizeof ga);
    k = 1;
    res("ro lookup", elem(BPF_MAP_LOOKUP_ELEM, ro, &k, &out, 0));
    printf("ro value %lx\n", out);
    res("ro update", elem(BPF_MAP_UPDATE_ELEM, ro, &k, &v, 0));
    ga.open_flags = BPF_F_WRONLY;
    int wo = bpf(BPF_MAP_GET_FD_BY_ID, &ga, sizeof ga);
    res("wo lookup", elem(BPF_MAP_LOOKUP_ELEM, wo, &k, &out, 0));
    ga.open_flags = BPF_F_RDONLY | BPF_F_WRONLY;
    res("both flags", bpf(BPF_MAP_GET_FD_BY_ID, &ga, sizeof ga));
    ga.open_flags = 0;
    ga.map_id = 0x7fffffff;
    res("absent id", bpf(BPF_MAP_GET_FD_BY_ID, &ga, sizeof ga));
    int rom = mk(BPF_MAP_TYPE_HASH, 4, 4, 4, BPF_F_RDONLY);
    res("rdonly map update", elem(BPF_MAP_UPDATE_ELEM, rom, &k, &v, 0));
    res("rdonly|wronly create", mk(BPF_MAP_TYPE_HASH, 4, 4, 4, BPF_F_RDONLY | BPF_F_WRONLY));
    union bpf_attr na = {0};
    na.map_type = BPF_MAP_TYPE_ARRAY;
    na.key_size = 4;
    na.value_size = 4;
    na.max_entries = 1;
    strcpy(na.map_name, "bad-name");
    res("bad name", bpf(BPF_MAP_CREATE, &na, sizeof na));
    union bpf_attr xa = {0};
    xa.map_fd = a;
    xa.flags = 1;
    res("freeze extra field", bpf(BPF_MAP_FREEZE, &xa, sizeof xa));
    // Unprivileged.
    int f = open("/proc/sys/kernel/unprivileged_bpf_disabled", O_RDONLY);
    char b[8] = {0};
    if (f >= 0 && read(f, b, 7) > 0)
        printf("unprivileged_bpf_disabled %c\n", b[0]);
    const char *vals[] = {"3", "0", "2", "1", "0"};
    for (int i = 0; i < 5; i++) {
        int w = open("/proc/sys/kernel/unprivileged_bpf_disabled", O_WRONLY);
        long r2 = write(w, vals[i], 1);
        printf("write %s: %ld %s\n", vals[i], r2, r2 < 0 ? strerrorname_np(errno) : "");
        close(w);
    }
    if (fork() == 0) {
        if (setuid(1000))
            return 1;
        res("unprivileged create", mk(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0));
        exit(0);
    }
    wait(0);
    printf("TEST PASS bpfmap\n");
    return 0;
}
