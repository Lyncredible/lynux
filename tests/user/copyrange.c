// Native x86-64 copy_file_range, with no libc fallback.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #x, errno); exit(1); } } while (0)
#define ERR(x,e) CHECK((x) == -1 && errno == (e))
#define COPY(...) syscall(SYS_copy_file_range, __VA_ARGS__)
static char data[180123], result[sizeof data];
static volatile sig_atomic_t limited;
static void limit(int sig) { limited = sig; }

int main(void) {
    CHECK(chdir("/tmp") == 0);
    int a = open("src", O_CREAT|O_RDWR, 0644), b = open("dst", O_CREAT|O_RDWR, 0644);
    CHECK(a >= 0 && b >= 0);
    for (size_t i = 0; i < sizeof data; i++) data[i] = (char)(i * 37 + i / 257);
    CHECK(write(a, data, sizeof data) == sizeof data);
    off_t x = 7, y = 5;
    CHECK(COPY(a, &x, b, &y, 9, 0) == 9 && x == 16 && y == 14);
    CHECK(lseek(a, 0, SEEK_CUR) == sizeof data && lseek(b, 0, SEEK_CUR) == 0);
    CHECK(pread(b, result, 14, 0) == 14 && !memcmp(result, "\0\0\0\0\0", 5));
    CHECK(!memcmp(result + 5, data + 7, 9));
    CHECK(lseek(a, 0, SEEK_SET) == 0);
    int alias = dup(a);
    CHECK(alias >= 0);
    size_t done = 0;
    while (done < sizeof data) {
        long n = COPY(alias, NULL, b, NULL, sizeof data, 0);
        CHECK(n > 0 && n <= sizeof data - done);
        done += n;
        CHECK(lseek(a, 0, SEEK_CUR) == done && lseek(b, 0, SEEK_CUR) == done);
    }
    CHECK(COPY(a, NULL, b, NULL, 1, 0) == 0);
    CHECK(pread(b, result, sizeof result, 0) == sizeof data && !memcmp(result, data, sizeof data));
    CHECK(link("src", "same") == 0);
    int same = open("same", O_RDWR);
    x = 0; y = 3;
    ERR(COPY(a, &x, same, &y, 4, 0), EINVAL);
    CHECK(!x && y == 3);
    CHECK(COPY(a, &x, same, &y, 3, 0) == 3 && x == 3 && y == 6);
    CHECK(pread(a, result, 3, 3) == 3 && !memcmp(result, data, 3));
    CHECK(COPY(a, &x, a, &x, 0, 0) == 0);
    x = sizeof data - 2;
    CHECK(COPY(a, &x, b, NULL, 100, 0) == 2 && x == sizeof data);
    CHECK(lseek(b, 0, SEEK_CUR) == sizeof data + 2);
    x = -1;
    ERR(COPY(a, &x, b, NULL, 1, 0), EOVERFLOW);
    x = 0;
    ERR(COPY(a, &x, b, NULL, 1, 1), EINVAL);
    ERR(COPY(a, (void *)1, b, NULL, 1, 0), EFAULT);
    ERR(COPY(-1, &x, b, NULL, 1, 0), EBADF);
    ERR(COPY(a, &x, open("dst", O_RDONLY), NULL, 1, 0), EBADF);
    ERR(COPY(a, &x, open("dst", O_WRONLY|O_APPEND), NULL, 1, 0), EBADF);
    ERR(COPY(open(".", O_RDONLY), NULL, b, NULL, 1, 0), EISDIR);
    int p[2];
    CHECK(!pipe(p));
    ERR(COPY(p[0], NULL, b, NULL, 1, 0), EINVAL);
    CHECK(!mkdir("other",0755) && !mount("tmpfs","other","tmpfs",0,NULL));
    int other = open("other/dst", O_RDWR|O_CREAT, 0600);
    CHECK(other >= 0);
    ERR(COPY(a, &x, other, NULL, 1, 0), EXDEV);
    CHECK(close(other) == 0 && !umount("other"));
    CHECK(!x);
    signal(SIGXFSZ, limit);
    struct rlimit rl = {10, RLIM_INFINITY};
    CHECK(!setrlimit(RLIMIT_FSIZE, &rl));
    y = 8;
    CHECK(COPY(a, &x, b, &y, 8, 0) == 2 && x == 2 && y == 10 && !limited);
    ERR(COPY(a, &x, b, &y, 1, 0), EFBIG);
    CHECK(limited == SIGXFSZ && x == 2 && y == 10);
    puts("TEST PASS copyrange");
}
