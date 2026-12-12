// Compare both native x86-64 directory record layouts on tmpfs.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s errno=%d\n", __LINE__, #x, errno); exit(1); } } while (0)
struct entry {
    uint64_t ino, off;
    uint16_t len;
    unsigned char data[];
};

static void check(int nr, int other, int fd) {
    unsigned char b[512] __attribute__((aligned(8)));
    int legacy = nr == SYS_getdents;
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(syscall(nr, fd, b, 23) == -1 && errno == EINVAL);
    CHECK(syscall(nr, fd, NULL, sizeof b) == -1 && errno == EFAULT);
    long n = syscall(nr, fd, b, sizeof b);
    CHECK(n > 0 && n <= sizeof b);
    const char *names[] = {".", "..", "alpha", "long-directory", "link"};
    unsigned char types[] = {DT_DIR, DT_DIR, DT_REG, DT_DIR, DT_LNK};
    unsigned seen = 0;
    uint64_t cookie = 0, resume = 0;
    char following[64] = {0};
    int index = 0;
    for (long pos = 0; pos < n;) {
        struct entry *e = (void *)(b + pos);
        CHECK(n - pos >= 24 && e->len >= 24 && e->len % 8 == 0 && e->len <= n - pos);
        const char *name = (char *)e->data + !legacy;
        CHECK(memchr(name, 0, e->len - 19));
        CHECK(e->len == ((20 + strlen(name) + 7) & ~7UL));
        unsigned i = 0;
        while (i < 5 && strcmp(name, names[i])) i++;
        CHECK(i < 5 && !(seen & (1u << i)));
        seen |= 1u << i;
        CHECK((legacy ? b[pos + e->len - 1] : e->data[0]) == types[i]);
        struct stat st;
        CHECK(fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_ino == e->ino);
        if (!pos) cookie = e->off;
        if (index == 2) resume = e->off;
        if (index == 3) strcpy(following, name);
        index++;
        pos += e->len;
    }
    CHECK(seen == 31 && syscall(nr, fd, b, sizeof b) == 0);
    CHECK(lseek(fd, resume, SEEK_SET) == (off_t)resume);
    CHECK(syscall(other, fd, b, sizeof b) > 0);
    CHECK(!strcmp((char *)b + 18 + legacy, following));
    CHECK(lseek(fd, cookie, SEEK_SET) == (off_t)cookie);
    CHECK(syscall(other, fd, b, 24) == 24);
    CHECK(!strcmp((char *)b + 18 + legacy, ".."));
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    char *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(pages != MAP_FAILED && !mprotect(pages + 4096, 4096, PROT_NONE));
    CHECK(syscall(nr, fd, pages + 4096 - 24, 48) == 24);
    CHECK(syscall(nr, fd, b, 24) == 24 && !strcmp((char *)b + 18 + !legacy, ".."));
    CHECK(!munmap(pages, 8192));
}

int main(void) {
    CHECK(!mkdir("/tmp/entries", 0755));
    int fd = open("/tmp/entries", O_DIRECTORY | O_RDONLY);
    CHECK(fd >= 0);
    int f = openat(fd, "alpha", O_CREAT | O_RDWR, 0644);
    CHECK(f >= 0 && mkdirat(fd, "long-directory", 0755) == 0 && !symlinkat("alpha", fd, "link"));
    int path = openat(fd, ".", O_PATH);
    char b[128];
    CHECK(path >= 0 && syscall(SYS_getdents, path, b, sizeof b) == -1 && errno == EBADF);
    CHECK(syscall(SYS_getdents, f, b, sizeof b) == -1 && errno == ENOTDIR);
    check(SYS_getdents, SYS_getdents64, fd);
    check(SYS_getdents64, SYS_getdents, fd);
    puts("TEST PASS dirents");
}
