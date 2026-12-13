// Linux 6.8+ mount inspection: statmount(2) and listmount(2).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    mkdir("/mnt", 0755);
    CHECK(mount("my_tmp", "/mnt", "tmpfs", MS_RDONLY | MS_NOSUID, 0) == 0);

    // listmount from LSMT_ROOT: forward, reverse and pagination.
    struct mnt_id_req req;
    memset(&req, 0, sizeof req);
    req.size = MNT_ID_REQ_SIZE_VER0;
    req.mnt_id = LSMT_ROOT;
    uint64_t ids[64] = {0};
    long n = syscall(458, &req, ids, 64, 0);
    CHECK(n >= 2);

    uint64_t rids[64] = {0};
    long rn = syscall(458, &req, rids, 64, LISTMOUNT_REVERSE);
    CHECK(rn == n && rids[0] == ids[n - 1] && rids[n - 1] == ids[0]);

    // Pagination with param = ids[0].
    req.param = ids[0];
    uint64_t pids[64] = {0};
    long pn = syscall(458, &req, pids, 64, 0);
    CHECK(pn == n - 1 && pids[0] == ids[1]);
    puts("listmount ok");

    // statmount on each listed mount; locate our /mnt tmpfs mount.
    char buf[4096];
    int found_mnt = 0, found_root = 0;
    for (long i = 0; i < n; i++) {
        memset(&req, 0, sizeof req);
        req.size = MNT_ID_REQ_SIZE_VER0;
        req.mnt_id = ids[i];
        req.param = STATMOUNT_SB_BASIC | STATMOUNT_MNT_BASIC | STATMOUNT_MNT_ROOT |
                    STATMOUNT_MNT_POINT | STATMOUNT_FS_TYPE | STATMOUNT_MNT_NS_ID |
                    STATMOUNT_SB_SOURCE | STATMOUNT_SUPPORTED_MASK;
        memset(buf, 0, sizeof buf);
        CHECK(syscall(457, &req, buf, sizeof buf, 0) == 0);
        struct statmount *sm = (struct statmount *)buf;
        CHECK(sm->size >= sizeof(*sm));
        CHECK((sm->mask & STATMOUNT_MNT_BASIC) && sm->mnt_id == ids[i]);
        CHECK((sm->mask & STATMOUNT_MNT_POINT) && (sm->mask & STATMOUNT_FS_TYPE));
        CHECK((sm->mask & STATMOUNT_MNT_NS_ID) && sm->mnt_ns_id != 0);
        CHECK((sm->mask & STATMOUNT_SUPPORTED_MASK) && (sm->supported_mask & STATMOUNT_MNT_BASIC));
        const char *pt = sm->str + sm->mnt_point;
        const char *ty = sm->str + sm->fs_type;
        if (strcmp(pt, "/") == 0) {
            found_root = 1;
            CHECK(sm->mnt_parent_id != 0);
        }
        if (strcmp(pt, "/mnt") == 0) {
            found_mnt = 1;
            CHECK(strcmp(ty, "tmpfs") == 0);
            CHECK((sm->mask & STATMOUNT_SB_BASIC) && sm->sb_magic == 0x01021994ULL);
            CHECK((sm->mnt_attr & (MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID)) ==
                  (MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID));
            if (sm->mask & STATMOUNT_SB_SOURCE)
                CHECK(strcmp(sm->str + sm->sb_source, "my_tmp") == 0);
        }
    }
    CHECK(found_root && found_mnt);

    // Validation & error cases.
    memset(&req, 0, sizeof req);
    req.size = 16;
    ERR(syscall(458, &req, ids, 64, 0), EINVAL);
    req.size = MNT_ID_REQ_SIZE_VER0;
    req.mnt_id = LSMT_ROOT;
    ERR(syscall(458, &req, ids, 64, 2), EINVAL);
    req.mnt_id = 99999999;
    ERR(syscall(458, &req, ids, 64, 0), EINVAL);

    req.mnt_id = ids[0];
    req.param = STATMOUNT_MNT_POINT;
    ERR(syscall(457, &req, buf, 16, 0), EOVERFLOW);
    ERR(syscall(457, &req, buf, sizeof buf, 4), EINVAL);
    req.mnt_id = 99999999;
    ERR(syscall(457, &req, buf, sizeof buf, 0), EINVAL);
    puts("statmount ok");

    puts("TEST PASS statmount");
    return 0;
}
