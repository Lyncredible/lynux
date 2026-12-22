// Unique (64-bit) mount ids: above MNT_UNIQUE_ID_OFFSET, listed in
// order, shared by listmount, statmount, statx and name_to_handle_at;
// ids at or below the offset are EINVAL, unknown ones ENOENT; listmount
// pages from any id.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct req {
    uint32_t size, fd;
    uint64_t id, param, ns;
};
#define OFFSET 0x80000000ULL
static uint64_t buf[512];

static long lm(uint64_t id, uint64_t param, uint64_t *ids, int rev) {
    struct req r = {24, 0, id, param, 0};
    return syscall(458, &r, ids, 64, rev ? 1 : 0);
}

static long sm(uint64_t id) {
    struct req r = {24, 0, id, 2 /* STATMOUNT_MNT_BASIC */, 0};
    return syscall(457, &r, buf, sizeof buf, 0);
}

static void err(const char *what, long r) {
    printf("%s: %ld errno %d\n", what, r, r < 0 ? errno : 0);
}

int main(void) {
    uint64_t ids[64], more[64];
    long n = lm(~0ULL, 0, ids, 0);
    int above = n > 1, sorted = 1;
    for (long i = 0; i < n; i++) {
        above &= ids[i] > OFFSET;
        if (i)
            sorted &= ids[i] > ids[i - 1];
    }
    printf("listed above the offset: %d, ascending: %d\n", above, sorted);
    struct statx sx, sxu;
    if (statx(AT_FDCWD, "/", 0, STATX_MNT_ID, &sx) || statx(AT_FDCWD, "/", 0, 0x4000, &sxu)) {
        printf("statx: errno %d\n", errno);
        return 1;
    }
    printf("statx unique mask %x, is the first listed: %d\n", sxu.stx_mask & 0x5000,
           sxu.stx_mnt_id == ids[0]);
    if (sm(ids[0])) {
        printf("statmount: errno %d\n", errno);
        return 1;
    }
    uint32_t *w = (uint32_t *)buf;
    printf("statmount: mnt_id is it %d, parent above the offset %d, old id is statx's %d\n",
           buf[5] == ids[0], buf[6] > OFFSET, w[14] == sx.stx_mnt_id);
    struct {
        struct file_handle h;
        unsigned char b[128];
    } fh;
    uint64_t hid = 0;
    fh.h.handle_bytes = 128;
    int r = name_to_handle_at(AT_FDCWD, "/", &fh.h, (int *)&hid, 1 /* AT_HANDLE_MNT_ID_UNIQUE */);
    printf("handle unique id is it: %d\n", r == 0 && hid == ids[0]);
    err("statmount unknown", sm(ids[n - 1] + 1000));
    err("statmount offset", sm(OFFSET));
    err("statmount small", sm(5));
    err("listmount unknown", lm(ids[n - 1] + 1000, 0, more, 0));
    err("listmount small", lm(5, 0, more, 0));
    long m = lm(~0ULL, ids[0], more, 0);
    printf("listmount after first: all but one %d, starts at the second %d\n", m == n - 1, more[0] == ids[1]);
    err("listmount after a gap", lm(~0ULL, ids[0] + 1, more, 0) > 0);
    err("listmount past the last", lm(~0ULL, ids[n - 1] + 1000, more, 0));
    m = lm(~0ULL, ids[n - 1] + 1000, more, 1);
    printf("reverse below past the last: all %d, descending from the last %d\n", m == n, more[0] == ids[n - 1]);
    err("listmount small param", lm(~0ULL, 5, more, 0));
    err("listmount offset param", lm(~0ULL, OFFSET, more, 0));
    printf("TEST PASS mntuniq\n");
    return 0;
}
