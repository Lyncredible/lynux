// Compare directory and file synchronization on mounted pseudo-filesystems.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)

static void check_sync(const char *name, int fd, int expected) {
    CHECK(fd >= 0);
    int full = fsync(fd) == 0 ? 0 : errno;
    int data = fdatasync(fd) == 0 ? 0 : errno;
    printf("%s fsync=%d fdatasync=%d\n", name, full, data);
    CHECK(full == expected && data == expected);
    CHECK(syncfs(fd) == 0);
    CHECK(close(fd) == 0);
}

int main(void) {
    CHECK(chdir("/tmp") == 0);
    const char *types[] = {"devpts", "mqueue", "sysfs"};
    for (int i = 0; i < 3; i++) {
        const char *t = types[i];
        CHECK(mkdir(t, 0755) == 0);
        CHECK(mount(t, t, t, 0, NULL) == 0);
        check_sync(t, open(t, O_RDONLY | O_DIRECTORY), i == 2 ? EINVAL : 0);
    }
    check_sync("cpu", open("sysfs/devices/system/cpu", O_RDONLY | O_DIRECTORY), EINVAL);
    check_sync("online", open("sysfs/devices/system/cpu/online", O_RDONLY), 0);
    check_sync("queue", mq_open("/sync-test", O_CREAT | O_RDWR, 0600, NULL), EINVAL);
    CHECK(mq_unlink("/sync-test") == 0);
    for (int i = 0; i < 3; i++) CHECK(umount(types[i]) == 0);
    puts("TEST PASS pseudofsync");
}
