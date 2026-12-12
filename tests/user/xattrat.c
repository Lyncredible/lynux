// Native x86-64 syscall ABI. Use numbers for runners with older libc headers.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>

enum { SET = 463, GET, LIST, REMOVE };
struct args { uint64_t value; uint32_t size, flags; };
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s errno=%d\n", __LINE__, #x, errno); exit(1); } } while (0)
#define ERR(x, e) CHECK((x) == -1 && errno == (e))

int main(void) {
    int d = open("/tmp", O_RDONLY | O_DIRECTORY);
    int fd = openat(d, "xa", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(d >= 0 && fd >= 0 && !symlinkat("xa", d, "sl"));
    const char key[] = "user.value";
    char value[] = "binary\0data", buf[128];
    struct args set = {(uintptr_t)value, sizeof value, XATTR_CREATE};
    struct args get = {(uintptr_t)buf, sizeof buf, 0};
    ERR(syscall(SET, d, "xa", 0, key, &set, 15UL), EINVAL);
    ERR(syscall(SET, d, "xa", 0, key, &set, 4097UL), E2BIG);
    ERR(syscall(SET, d, "xa", 0, key, NULL, 16UL), EFAULT);
    ERR(syscall(SET, d, "xa", AT_REMOVEDIR, key, &set, 16UL), EINVAL);
    CHECK(!syscall(SET, d, "xa", 0, key, &set, 16UL));
    ERR(syscall(SET, d, "xa", 0, key, &set, 16UL), EEXIST);
    CHECK(syscall(GET, d, "sl", 0, key, &get, 16UL) == sizeof value);
    CHECK(!memcmp(buf, value, sizeof value));
    ERR(syscall(GET, d, "sl", AT_SYMLINK_NOFOLLOW, key, &get, 16UL), ENODATA);
    ERR(syscall(GET, fd, "", 0, key, &get, 16UL), ENOENT);
    get.flags = 1;
    ERR(syscall(GET, fd, "", AT_EMPTY_PATH, key, &get, 16UL), EINVAL);
    get.flags = 0;
    get.size = 1;
    ERR(syscall(GET, fd, "", AT_EMPTY_PATH, key, &get, 16UL), ERANGE);
    get.size = 0;
    CHECK(syscall(GET, fd, "", AT_EMPTY_PATH, key, &get, 16UL) == sizeof value);
    struct { struct args a; uint64_t extra; } extended = {get, 1};
    ERR(syscall(GET, d, "xa", 0, key, &extended, sizeof extended), E2BIG);
    extended.extra = 0;
    CHECK(syscall(GET, d, "xa", 0, key, &extended, sizeof extended) == sizeof value);
    set.flags = XATTR_REPLACE;
    set.size = 3;
    CHECK(!syscall(SET, fd, "", AT_EMPTY_PATH, key, &set, sizeof set));
    CHECK(fgetxattr(fd, key, buf, sizeof buf) == 3 && !memcmp(buf, value, 3));
    CHECK(syscall(LIST, d, "xa", 0, NULL, 0UL) == sizeof key);
    CHECK(syscall(LIST, fd, "", AT_EMPTY_PATH, buf, sizeof buf) == sizeof key);
    CHECK(!memcmp(buf, key, sizeof key));
    CHECK(!mkdirat(d, "sticky", 0700) && !fchmodat(d, "sticky", 01777, 0));
    CHECK(!mkfifoat(d, "fifo", 0600));
    ERR(syscall(GET, d, "fifo", 0, key, &get, sizeof get), ENODATA);
    ERR(syscall(SET, d, "fifo", 0, key, &set, sizeof set), EPERM);
    ERR(syscall(REMOVE, d, "fifo", 0, key), EPERM);
    CHECK(!setxattr("/tmp/sticky", key, value, sizeof value, 0));
    CHECK(!fsetxattr(fd, "trusted.hidden", value, sizeof value, 0));
    // Descriptor inheritance does not grant xattr access after dropping IDs.
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(!setgid(1000) && !setuid(1000));
        ERR(syscall(GET, fd, "", AT_EMPTY_PATH, key, &get, 16UL), EACCES);
        ERR(syscall(SET, fd, "", AT_EMPTY_PATH, key, &set, 16UL), EACCES);
        ERR(syscall(REMOVE, fd, "", AT_EMPTY_PATH, key), EACCES);
        ERR(syscall(SET, d, "sticky", 0, key, &set, sizeof set), EPERM);
        ERR(removexattr("/tmp/sticky", key), EPERM);
        CHECK(getxattr("/tmp/sticky", key, buf, sizeof buf) == sizeof value);
        ERR(fgetxattr(fd, "trusted.hidden", buf, sizeof buf), ENODATA);
        ERR(fsetxattr(fd, "trusted.hidden", value, sizeof value, 0), EPERM);
        ERR(fremovexattr(fd, "trusted.hidden"), EPERM);
        CHECK(flistxattr(fd, buf, sizeof buf) == sizeof key && !memcmp(buf, key, sizeof key));
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(!fremovexattr(fd, "trusted.hidden"));
    CHECK(!syscall(REMOVE, d, "sl", 0, key));
    ERR(syscall(REMOVE, fd, "", AT_EMPTY_PATH, key), ENODATA);
    CHECK(syscall(LIST, fd, "", AT_EMPTY_PATH, NULL, 0UL) == 0);
    CHECK(syscall(LIST, fd, NULL, AT_EMPTY_PATH, NULL, 0UL) == 0);
    ERR(syscall(LIST, AT_FDCWD, "", AT_EMPTY_PATH, NULL, 0UL), EBADF);
    int op = openat(d, "xa", O_PATH);
    CHECK(op >= 0);
    ERR(syscall(LIST, op, "", AT_EMPTY_PATH, NULL, 0UL), EBADF);
    puts("TEST PASS xattrat");
}
