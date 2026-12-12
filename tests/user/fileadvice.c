// Check file advice and descriptor-scoped synchronization against Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))

static void invalid(int fd) {
    CHECK(posix_fadvise(fd, 0, 0, POSIX_FADV_NORMAL) == EBADF);
    CHECK(posix_fadvise(fd, 0, -1, 99) == EBADF);
    ERR(syncfs(fd), EBADF);
    ERR(fsync(fd), EBADF);
    ERR(fdatasync(fd), EBADF);
    ERR(sync_file_range(fd, 0, 0, SYNC_FILE_RANGE_WRITE), EBADF);
}

static void unsupported(int fd) {
    CHECK(fd >= 0);
    ERR(fsync(fd), EINVAL);
    ERR(fdatasync(fd), EINVAL);
}

int main(void) {
    CHECK(chdir("/tmp") == 0);
    int f = open("advice", O_CREAT|O_TRUNC|O_RDWR, 0600);
    int path = open("advice", O_PATH), wr = open("advice", O_WRONLY);
    int dir = open(".", O_RDONLY|O_DIRECTORY);
    CHECK(f >= 0 && path >= 0 && wr >= 0 && dir >= 0);
    CHECK(write(f, "hello", 5) == 5);
    invalid(-1);
    invalid(path);
    int hints[] = { POSIX_FADV_NORMAL, POSIX_FADV_RANDOM, POSIX_FADV_SEQUENTIAL,
                    POSIX_FADV_WILLNEED, POSIX_FADV_DONTNEED, POSIX_FADV_NOREUSE };
    for (size_t i = 0; i < sizeof hints / sizeof hints[0]; i++) {
        CHECK(posix_fadvise(f, 1, 3, hints[i]) == 0);
        CHECK(posix_fadvise(wr, 0, 0, hints[i]) == 0);
        CHECK(posix_fadvise(dir, 0, 0, hints[i]) == 0);
    }
    CHECK(posix_fadvise(f, -1, 1, POSIX_FADV_NORMAL) == 0);
    CHECK(posix_fadvise(f, INT64_MAX, 2, POSIX_FADV_WILLNEED) == 0);
    CHECK(posix_fadvise(f, 0, -1, POSIX_FADV_NORMAL) == EINVAL);
    CHECK(posix_fadvise(f, 0, 0, 6) == EINVAL);
    CHECK(posix_fadvise(f, 0, 0, -1) == EINVAL);
    CHECK(syncfs(dir) == 0 && syncfs(wr) == 0);
    char buf[5];
    CHECK(lseek(f, 0, SEEK_CUR) == 5);
    CHECK(pread(f, buf, 5, 0) == 5 && !memcmp(buf, "hello", 5));
    int p[2], s = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(s >= 0 && !pipe(p));
    CHECK(posix_fadvise(p[0], 0, 0, POSIX_FADV_NORMAL) == ESPIPE);
    CHECK(posix_fadvise(p[1], 0, -1, 99) == ESPIPE);
    CHECK(posix_fadvise(s, 0, 0, POSIX_FADV_NORMAL) == 0);
    CHECK(!syncfs(p[0]) && !syncfs(s));
    unsupported(p[0]);
    unsupported(s);
    CHECK(mknod("null", S_IFCHR | 0600, makedev(1, 3)) == 0);
    unsupported(open("null", O_RDWR));
    unsupported(STDOUT_FILENO);
    unsupported(eventfd(0, 0));
    unsupported(epoll_create1(0));
    unsupported(open("/proc/self/status", O_RDONLY));
    CHECK(!fsync(f) && !fdatasync(f) && !fsync(dir));
    puts("TEST PASS fileadvice");
}
