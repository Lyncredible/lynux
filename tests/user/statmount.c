// Linux 6.8+ mount inspection: statmount(2) and listmount(2).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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

// Self-contained UAPI definitions so the test builds on older distro headers too.
#define T_MNT_ID_REQ_SIZE_VER0 24
#define T_LSMT_ROOT (~0ULL)
#define T_LISTMOUNT_REVERSE 1U

#define T_STATMOUNT_SB_BASIC       0x0001ULL
#define T_STATMOUNT_MNT_BASIC      0x0002ULL
#define T_STATMOUNT_MNT_ROOT       0x0008ULL
#define T_STATMOUNT_MNT_POINT      0x0010ULL
#define T_STATMOUNT_FS_TYPE        0x0020ULL
#define T_STATMOUNT_MNT_NS_ID      0x0040ULL
#define T_STATMOUNT_SB_SOURCE      0x0200ULL
#define T_STATMOUNT_SUPPORTED_MASK 0x1000ULL

#define T_MOUNT_ATTR_RDONLY 0x0001ULL
#define T_MOUNT_ATTR_NOSUID 0x0002ULL

struct t_mnt_id_req {
    uint32_t size;
    uint32_t mnt_fd;
    uint64_t mnt_id;
    uint64_t param;
    uint64_t mnt_ns_id;
};

struct t_statmount {
    uint32_t size;
    uint32_t mnt_opts;
    uint64_t mask;
    uint32_t sb_dev_major;
    uint32_t sb_dev_minor;
    uint64_t sb_magic;
    uint32_t sb_flags;
    uint32_t fs_type;
    uint64_t mnt_id;
    uint64_t mnt_parent_id;
    uint32_t mnt_id_old;
    uint32_t mnt_parent_id_old;
    uint64_t mnt_attr;
    uint64_t mnt_propagation;
    uint64_t mnt_peer_group;
    uint64_t mnt_master;
    uint64_t propagate_from;
    uint32_t mnt_root;
    uint32_t mnt_point;
    uint64_t mnt_ns_id;
    uint32_t fs_subtype;
    uint32_t sb_source;
    uint32_t opt_num;
    uint32_t opt_array;
    uint32_t opt_sec_num;
    uint32_t opt_sec_array;
    uint64_t supported_mask;
    uint32_t mnt_uidmap_num;
    uint32_t mnt_uidmap;
    uint32_t mnt_gidmap_num;
    uint32_t mnt_gidmap;
    uint64_t __spare2[43];
    char str[];
};

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    CHECK(sizeof(struct t_statmount) == 512);

    mkdir("/mnt", 0755);
    CHECK(mount("my_tmp", "/mnt", "tmpfs", MS_RDONLY | MS_NOSUID, 0) == 0);

    // listmount from LSMT_ROOT: forward, reverse and pagination.
    struct t_mnt_id_req req;
    memset(&req, 0, sizeof req);
    req.size = T_MNT_ID_REQ_SIZE_VER0;
    req.mnt_id = T_LSMT_ROOT;
    uint64_t ids[64] = {0};
    long n = syscall(458, &req, ids, 64, 0);
    CHECK(n >= 2);

    uint64_t rids[64] = {0};
    long rn = syscall(458, &req, rids, 64, T_LISTMOUNT_REVERSE);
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
        req.size = T_MNT_ID_REQ_SIZE_VER0;
        req.mnt_id = ids[i];
        req.param = T_STATMOUNT_SB_BASIC | T_STATMOUNT_MNT_BASIC | T_STATMOUNT_MNT_ROOT |
                    T_STATMOUNT_MNT_POINT | T_STATMOUNT_FS_TYPE | T_STATMOUNT_MNT_NS_ID |
                    T_STATMOUNT_SB_SOURCE | T_STATMOUNT_SUPPORTED_MASK;
        memset(buf, 0, sizeof buf);
        CHECK(syscall(457, &req, buf, sizeof buf, 0) == 0);
        struct t_statmount *sm = (struct t_statmount *)buf;
        CHECK(sm->size >= sizeof(*sm));
        CHECK((sm->mask & T_STATMOUNT_MNT_BASIC) && sm->mnt_id == ids[i]);
        CHECK((sm->mask & T_STATMOUNT_MNT_POINT) && (sm->mask & T_STATMOUNT_FS_TYPE));
        CHECK((sm->mask & T_STATMOUNT_MNT_NS_ID) && sm->mnt_ns_id != 0);
        CHECK((sm->mask & T_STATMOUNT_SUPPORTED_MASK) && (sm->supported_mask & T_STATMOUNT_MNT_BASIC));
        const char *pt = sm->str + sm->mnt_point;
        const char *ty = sm->str + sm->fs_type;
        if (strcmp(pt, "/") == 0) {
            found_root = 1;
            CHECK(sm->mnt_parent_id != 0);
        }
        if (strcmp(pt, "/mnt") == 0) {
            found_mnt = 1;
            CHECK(strcmp(ty, "tmpfs") == 0);
            CHECK((sm->mask & T_STATMOUNT_SB_BASIC) && sm->sb_magic == 0x01021994ULL);
            CHECK((sm->mnt_attr & (T_MOUNT_ATTR_RDONLY | T_MOUNT_ATTR_NOSUID)) ==
                  (T_MOUNT_ATTR_RDONLY | T_MOUNT_ATTR_NOSUID));
            if (sm->mask & T_STATMOUNT_SB_SOURCE)
                CHECK(strcmp(sm->str + sm->sb_source, "my_tmp") == 0);
        }
    }
    CHECK(found_root && found_mnt);

    // Validation & error cases.
    memset(&req, 0, sizeof req);
    req.size = 16;
    ERR(syscall(458, &req, ids, 64, 0), EINVAL);
    req.size = 8192;
    ERR(syscall(458, &req, ids, 64, 0), E2BIG);
    ERR(syscall(457, &req, buf, sizeof buf, 0), E2BIG);
    memset(&req, 0, sizeof req);
    req.size = T_MNT_ID_REQ_SIZE_VER0;
    req.mnt_id = T_LSMT_ROOT;
    req.mnt_fd = 1;
    ERR(syscall(458, &req, ids, 64, 0), EINVAL);
    req.mnt_fd = 0;
    req.param = 99999999;
    ERR(syscall(458, &req, ids, 64, 0), EINVAL);
    req.param = 0;
    ERR(syscall(458, &req, ids, 64, 2), EINVAL);
    req.mnt_id = 99999999;
    ERR(syscall(458, &req, ids, 64, 0), EINVAL);

    req.mnt_id = ids[0];
    req.param = T_STATMOUNT_MNT_POINT;
    ERR(syscall(457, &req, buf, 16, 0), EOVERFLOW);
    ERR(syscall(457, &req, buf, sizeof buf, 4), EINVAL);
    req.mnt_id = 99999999;
    ERR(syscall(457, &req, buf, sizeof buf, 0), EINVAL);

    // STATMOUNT_BY_FD: works on /mnt fd, fails EINVAL on pipe fd.
    int mfd = open("/mnt", O_RDONLY);
    CHECK(mfd >= 0);
    memset(&req, 0, sizeof req);
    req.size = T_MNT_ID_REQ_SIZE_VER0;
    req.mnt_fd = (uint32_t)mfd;
    req.param = T_STATMOUNT_MNT_POINT | T_STATMOUNT_FS_TYPE;
    memset(buf, 0, sizeof buf);
    CHECK(syscall(457, &req, buf, sizeof buf, 1 /* STATMOUNT_BY_FD */) == 0);
    struct t_statmount *bsm = (struct t_statmount *)buf;
    CHECK(strcmp(bsm->str + bsm->mnt_point, "/mnt") == 0);
    CHECK(strcmp(bsm->str + bsm->fs_type, "tmpfs") == 0);
    close(mfd);

    int pfds[2];
    CHECK(pipe(pfds) == 0);
    req.mnt_fd = (uint32_t)pfds[0];
    ERR(syscall(457, &req, buf, sizeof buf, 1 /* STATMOUNT_BY_FD */), EINVAL);
    close(pfds[0]);
    close(pfds[1]);
    puts("statmount ok");

    puts("TEST PASS statmount");
    return 0;
}
