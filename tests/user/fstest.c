// Filesystem semantics test, run on a directory (tmpfs or a mounted ext2/3).
// Usage: fstest DIR [BLOCK_DEVICE]
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static char path[4096];
static const char *P(const char *dir, const char *rel) {
    snprintf(path, sizeof path, "%s/%s", dir, rel);
    return path;
}

static unsigned rnd = 12345;
static unsigned next(void) { return rnd = rnd * 1103515245 + 12345; }

// Random writes and truncates checked against an in-memory model.
static void t_model(const char *d) {
    enum { MAX = 3 << 20 };
    static char model[MAX], got[MAX];
    size_t size = 0;
    int fd = open(P(d, "model"), O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    for (int i = 0; i < 300; i++) {
        unsigned op = next() % 10;
        if (op < 7) {
            size_t off = next() % (MAX - 70000), len = next() % 65536;
            if (next() % 4 == 0) off = size; // append
            for (size_t k = 0; k < len; k++) model[off + k] = (char)next();
            CHECK(pwrite(fd, model + off, len, off) == (ssize_t)len);
            if (off > size) memset(model + size, 0, off - size);
            if (off + len > size) size = off + len;
        } else if (op < 9) {
            size_t n = next() % (size + 1 + 20000);
            if (n > MAX - 70000) n = MAX - 70000;
            CHECK(ftruncate(fd, n) == 0);
            if (n > size) memset(model + size, 0, n - size);
            size = n;
        } else {
            CHECK(fsync(fd) == 0);
        }
    }
    struct stat st;
    CHECK(syncfs(fd) == 0);
    CHECK(fstat(fd, &st) == 0 && (size_t)st.st_size == size);
    CHECK(pread(fd, got, MAX, 0) == (ssize_t)size && memcmp(got, model, size) == 0);
    close(fd);
    // Reopen: same contents through a fresh file description.
    fd = open(P(d, "model"), O_RDONLY);
    CHECK(read(fd, got, MAX) == (ssize_t)size && memcmp(got, model, size) == 0);
    close(fd);
}

// Sparse files: holes read as zeros and use no blocks.
static void t_sparse(const char *d) {
    int fd = open(P(d, "sparse"), O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(pwrite(fd, "end", 3, 50 << 20) == 3);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == (50 << 20) + 3 && st.st_blocks < 1024);
    char b[4096];
    CHECK(pread(fd, b, sizeof b, 20 << 20) == sizeof b);
    for (size_t i = 0; i < sizeof b; i++) CHECK(b[i] == 0);
    CHECK(pread(fd, b, 3, 50 << 20) == 3 && memcmp(b, "end", 3) == 0);
    close(fd);
    CHECK(unlink(P(d, "sparse")) == 0);
}

// Many entries: directory spans many blocks; delete half, re-add, list.
static void t_bigdir(const char *d) {
    char dir[512], n[600];
    snprintf(dir, sizeof dir, "%s/bigdir", d);
    CHECK(mkdir(dir, 0755) == 0);
    for (int i = 0; i < 1500; i++) {
        snprintf(n, sizeof n, "%s/file-with-a-longish-name-%05d", dir, i);
        int fd = open(n, O_CREAT | O_WRONLY | O_EXCL, 0600);
        CHECK(fd >= 0);
        close(fd);
    }
    for (int i = 0; i < 1500; i += 2) {
        snprintf(n, sizeof n, "%s/file-with-a-longish-name-%05d", dir, i);
        CHECK(unlink(n) == 0);
    }
    for (int i = 0; i < 300; i++) {
        snprintf(n, sizeof n, "%s/x%d", dir, i);
        CHECK(mkdir(n, 0700) == 0);
    }
    int count = 0, dots = 0;
    DIR *dp = opendir(dir);
    struct dirent *e;
    while ((e = readdir(dp))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) dots++;
        else count++;
    }
    closedir(dp);
    CHECK(count == 750 + 300 && dots == 2);
    struct stat st;
    CHECK(stat(dir, &st) == 0 && st.st_nlink == 2 + 300);
    snprintf(n, sizeof n, "%s/file-with-a-longish-name-00001", dir);
    CHECK(rmdir(dir) == -1 && errno == ENOTEMPTY);
    CHECK(open(n, O_CREAT | O_EXCL | O_WRONLY, 0600) == -1 && errno == EEXIST);
}

static void t_names(const char *d) {
    char dir[512], a[600], b[600];
    snprintf(dir, sizeof dir, "%s/names", d);
    CHECK(mkdir(dir, 0755) == 0);
    snprintf(a, sizeof a, "%s/a", dir);
    snprintf(b, sizeof b, "%s/b", dir);
    int fd = open(a, O_CREAT | O_WRONLY, 0644);
    CHECK(write(fd, "AAA", 3) == 3);
    close(fd);
    fd = open(b, O_CREAT | O_WRONLY, 0644);
    CHECK(write(fd, "B", 1) == 1);
    close(fd);
    // rename over an existing file replaces it atomically
    CHECK(rename(a, b) == 0);
    struct stat st;
    CHECK(stat(a, &st) == -1 && errno == ENOENT);
    CHECK(stat(b, &st) == 0 && st.st_size == 3 && st.st_nlink == 1);
    // hard links
    CHECK(link(b, a) == 0 && stat(b, &st) == 0 && st.st_nlink == 2);
    CHECK(rename(a, b) == 0); // same inode: no-op
    CHECK(stat(a, &st) == 0 && st.st_nlink == 2);
    CHECK(unlink(a) == 0 && stat(b, &st) == 0 && st.st_nlink == 1);
    // directory rename across parents updates ".." and link counts
    char s1[600], s2[600], s3[600];
    snprintf(s1, sizeof s1, "%s/d1", dir);
    snprintf(s2, sizeof s2, "%s/d2", dir);
    snprintf(s3, sizeof s3, "%s/d2/d1", dir);
    CHECK(mkdir(s1, 0755) == 0 && mkdir(s2, 0755) == 0);
    CHECK(stat(dir, &st) == 0 && st.st_nlink == 4);
    CHECK(rename(s1, s3) == 0);
    CHECK(stat(dir, &st) == 0 && st.st_nlink == 3);
    CHECK(stat(s2, &st) == 0 && st.st_nlink == 3);
    char dd[700];
    snprintf(dd, sizeof dd, "%s/..", s3);
    struct stat p2;
    CHECK(stat(dd, &st) == 0 && stat(s2, &p2) == 0 && st.st_ino == p2.st_ino);
    CHECK(rename(s2, s3) == -1 && errno == EINVAL); // into own subtree
    // symlinks
    char l[600], t[4096];
    snprintf(l, sizeof l, "%s/sl", dir);
    memset(t, 'y', 300);
    t[300] = 0;
    CHECK(symlink(t, l) == 0);
    char r[4096];
    CHECK(readlink(l, r, sizeof r) == 300 && memcmp(r, t, 300) == 0);
    CHECK(lstat(l, &st) == 0 && S_ISLNK(st.st_mode) && st.st_size == 300);
    // chmod/chown/utimes persist in the inode
    int root = geteuid() == 0;
    CHECK(chmod(b, 0600) == 0 && (!root || chown(b, 1234, 5678) == 0));
    struct timespec ts[2] = {{1000000000, 0}, {1200000000, 0}};
    CHECK(utimensat(AT_FDCWD, b, ts, 0) == 0);
    CHECK(stat(b, &st) == 0 && (st.st_mode & 07777) == 0600 && (!root || (st.st_uid == 1234 && st.st_gid == 5678)));
    CHECK(st.st_mtime == 1200000000);
    // fchmodat2: flags honoured; a symlink itself can't be chmodded.
    CHECK(syscall(452, AT_FDCWD, b, 0640, 0) == 0 && stat(b, &st) == 0 &&
          (st.st_mode & 07777) == 0640);
    CHECK(syscall(452, AT_FDCWD, l, 0600, AT_SYMLINK_NOFOLLOW) == -1 && errno == EOPNOTSUPP);
    CHECK(syscall(452, AT_FDCWD, b, 0600, 1) == -1 && errno == EINVAL);
    int pfd = open(b, O_PATH);
    CHECK(syscall(452, pfd, "", 0600, AT_EMPTY_PATH) == 0 && stat(b, &st) == 0 &&
          (st.st_mode & 07777) == 0600);
    close(pfd);
    // fifo and device nodes
    char f[600];
    snprintf(f, sizeof f, "%s/fifo", dir);
    CHECK(mkfifo(f, 0600) == 0 && stat(f, &st) == 0 && S_ISFIFO(st.st_mode));
    snprintf(f, sizeof f, "%s/null", dir);
    if (!root) return;
    CHECK(mknod(f, S_IFCHR | 0666, makedev(1, 3)) == 0);
    fd = open(f, O_WRONLY);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1);
    close(fd);
    CHECK(stat(f, &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 1 && minor(st.st_rdev) == 3);
}

// An unlinked file stays usable while open; its space is freed on close.
static void t_unlinked_open(const char *d, int ext) {
    struct statfs s0, s1, s2;
    CHECK(statfs(d, &s0) == 0);
    int fd = open(P(d, "tmpbig"), O_RDWR | O_CREAT | O_TRUNC, 0600);
    static char buf[1 << 20];
    memset(buf, 'z', sizeof buf);
    for (int i = 0; i < 8; i++) CHECK(write(fd, buf, sizeof buf) == sizeof buf);
    CHECK(unlink(P(d, "tmpbig")) == 0);
    CHECK(statfs(d, &s1) == 0);
    CHECK(pread(fd, buf, 10, 5 << 20) == 10 && buf[0] == 'z');
    close(fd);
    CHECK(statfs(d, &s2) == 0);
    if (ext) {
        CHECK(s1.f_bfree + (8 << 20) / s1.f_bsize <= s0.f_bfree + 2);
        CHECK(s2.f_bfree == s0.f_bfree);
    }
}

// Shared file mappings are coherent with read/write and reach the disk on msync.
static void t_mmap(const char *d) {
    int fd = open(P(d, "mapped"), O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(ftruncate(fd, 3 * 4096) == 0);
    char *m = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(m != MAP_FAILED);
    memcpy(m + 4096 + 10, "via-mmap", 8);
    char b[8];
    CHECK(pread(fd, b, 8, 4096 + 10) == 8 && memcmp(b, "via-mmap", 8) == 0);
    CHECK(pwrite(fd, "via-write", 9, 2 * 4096) == 9);
    CHECK(memcmp(m + 2 * 4096, "via-write", 9) == 0);
    CHECK(msync(m, 3 * 4096, MS_SYNC) == 0);
    munmap(m, 3 * 4096);
    close(fd);
}

static void t_statfs(const char *d, int ext) {
    struct statfs s;
    CHECK(statfs(d, &s) == 0);
    if (ext) CHECK(s.f_type == 0xEF53 && s.f_blocks > 0 && s.f_bfree <= s.f_blocks && s.f_files > 0);
}

// Children writing concurrently to separate files.
static void t_concurrent(const char *d) {
    for (int c = 0; c < 4; c++) {
        if (fork() == 0) {
            char n[64];
            snprintf(n, sizeof n, "conc%d", c);
            int fd = open(P(d, n), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            char line[100];
            for (int i = 0; i < 2000; i++) {
                int k = snprintf(line, sizeof line, "%d:%d\n", c, i);
                if (write(fd, line, k) != k) _exit(1);
            }
            _exit(close(fd) != 0);
        }
    }
    for (int c = 0; c < 4; c++) {
        int st;
        CHECK(wait(&st) > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    for (int c = 0; c < 4; c++) {
        char n[64];
        snprintf(n, sizeof n, "conc%d", c);
        struct stat st;
        CHECK(stat(P(d, n), &st) == 0 && st.st_size > 2000 * 4);
    }
}

int main(int argc, char **argv) {
    const char *d = argc > 1 ? argv[1] : "/tmp";
    struct statfs s;
    CHECK(statfs(d, &s) == 0);
    int ext = s.f_type == 0xEF53;
    t_statfs(d, ext);
    t_model(d);
    t_sparse(d);
    t_names(d);
    t_bigdir(d);
    t_unlinked_open(d, ext);
    t_mmap(d);
    t_concurrent(d);
    if (argc > 2) {
        int disk = open(argv[2], O_RDONLY);
        CHECK(disk >= 0);
        CHECK(fsync(disk) == 0 && fdatasync(disk) == 0);
        close(disk);
    }
    printf("TEST PASS fstest %s\n", ext ? "ext" : "other");
    return 0;
}
