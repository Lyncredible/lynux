// name_to_handle_at AT_HANDLE_CONNECTABLE on ext4 (/dev/vda): the parent
// is encoded for non-directories (FILEID_INO32_GEN_PARENT), and the type
// carries FILEID_IS_CONNECTABLE / FILEID_IS_DIR.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef AT_HANDLE_CONNECTABLE
#define AT_HANDLE_CONNECTABLE 0x002
#endif
#ifndef AT_HANDLE_FID
#define AT_HANDLE_FID 0x200
#endif

struct fh {
    unsigned bytes;
    int type;
    unsigned w[32];
};

static unsigned long ino(const char *p) {
    struct stat s;
    return lstat(p, &s) ? 0 : s.st_ino;
}

// Encodes `p` (relative to `dfd`) with `flags` into a buffer of `room`
// bytes, and describes the result.
static int enc(const char *label, int dfd, const char *p, int flags, unsigned room, struct fh *h) {
    int mnt;
    memset(h, 0, sizeof *h);
    h->bytes = room;
    int r = name_to_handle_at(dfd, p, (struct file_handle *)h, &mnt, flags);
    int e = errno;
    printf("%s: %d errno %d bytes %u type %#x", label, r, r ? e : 0, h->bytes, h->type);
    if (r == 0 && h->bytes >= 8)
        printf(" ino %d", h->w[0] == ino(p));
    if (r == 0 && h->bytes >= 16)
        printf(" parent %d", h->w[2] == ino(*p ? "." : "..") || h->w[2] == ino(p[0] == '/' ? "/" : "."));
    printf("\n");
    return r;
}

static void open_h(const char *label, struct fh *h, int fl) {
    int fd = open_by_handle_at(AT_FDCWD, (struct file_handle *)h, fl);
    int e = errno;
    struct stat s;
    printf("%s: %s", label, fd >= 0 ? "opened" : "failed");
    if (fd >= 0) {
        fstat(fd, &s);
        printf(" %s", S_ISDIR(s.st_mode) ? "dir" : "file");
        close(fd);
    } else
        printf(" errno %d", e);
    printf("\n");
}

int main(void) {
    mkdir("/e", 0755);
    if (mount("/dev/vda", "/e", "ext4", 0, 0)) {
        printf("mount: errno %d\n", errno);
        return 1;
    }
    chdir("/e");
    mkdir("d", 0755);
    close(open("d/f", O_CREAT | O_WRONLY, 0644));
    close(open("top", O_CREAT | O_WRONLY, 0644));
    chdir("/e/d");
    struct fh h, hd, ht;
    enc("plain file", AT_FDCWD, "f", 0, 128, &h);
    enc("connectable file, 8 bytes", AT_FDCWD, "f", AT_HANDLE_CONNECTABLE, 8, &h);
    enc("connectable file", AT_FDCWD, "f", AT_HANDLE_CONNECTABLE, 128, &h);
    enc("connectable dir", AT_FDCWD, ".", AT_HANDLE_CONNECTABLE, 128, &hd);
    chdir("/e");
    enc("connectable file in root", AT_FDCWD, "top", AT_HANDLE_CONNECTABLE, 128, &ht);
    struct fh hr;
    enc("connectable root", AT_FDCWD, "/e", AT_HANDLE_CONNECTABLE, 128, &hr);
    struct fh x;
    int fd = open("/e/d/f", O_RDONLY);
    enc("connectable, empty path", fd, "", AT_HANDLE_CONNECTABLE | AT_EMPTY_PATH, 128, &x);
    enc("connectable with fid", AT_FDCWD, "/e/d/f", AT_HANDLE_CONNECTABLE | AT_HANDLE_FID, 128, &x);
    close(fd);
    symlink("d/f", "/e/l");
    enc("connectable symlink", AT_FDCWD, "/e/l", AT_HANDLE_CONNECTABLE, 128, &x);
    enc("connectable, followed", AT_FDCWD, "/e/l", AT_HANDLE_CONNECTABLE | AT_SYMLINK_FOLLOW, 128, &x);
    // Followed: the target and the directory holding it.
    printf("followed names target %d, target's dir %d\n", x.w[0] == ino("/e/d/f"), x.w[2] == ino("/e/d"));
    mkdir("/t", 0755);
    mount("t", "/t", "tmpfs", 0, 0);
    close(open("/t/f", O_CREAT | O_WRONLY, 0644));
    enc("tmpfs connectable", AT_FDCWD, "/t/f", AT_HANDLE_CONNECTABLE, 128, &x);
    enc("tmpfs connectable dir", AT_FDCWD, "/t", AT_HANDLE_CONNECTABLE, 128, &x);
    enc("proc connectable", AT_FDCWD, "/proc/self/stat", AT_HANDLE_CONNECTABLE, 128, &x);
    chdir("/e");
    open_h("open connectable file", &h, O_RDONLY);
    open_h("open connectable dir", &hd, O_RDONLY);
    open_h("open connectable file in root", &ht, O_RDONLY);
    struct fh m = h;
    m.type &= 0xffff;
    open_h("open without flags", &m, O_RDONLY);
    m = h;
    m.type |= 0x20000;
    open_h("open file marked dir", &m, O_RDONLY);
    m = hd;
    m.type &= ~0x20000;
    open_h("open dir unmarked", &m, O_RDONLY);
    m = h;
    m.type |= 0x40000;
    open_h("open unknown flag", &m, O_RDONLY);
    m = hd;
    m.type = (m.type & ~0x10000);
    open_h("open dir flag only", &m, O_RDONLY);
    m = h;
    m.type = 2;
    open_h("open as plain type 2", &m, O_RDONLY);
    m = h;
    m.type = 0x100ff;
    open_h("open invalid type", &m, O_RDONLY);
    m = h;
    m.type = 0xff;
    open_h("open plain invalid type", &m, O_RDONLY);
    m = h;
    m.type = 0x10102;
    open_h("open type 0x102", &m, O_RDONLY);
    m = h;
    m.bytes = 8;
    open_h("open connectable, 8 bytes", &m, O_RDONLY);
    // A file moved to another directory: the old parent is stale.
    rename("/e/d/f", "/e/f2");
    open_h("open after move", &h, O_RDONLY);
    rmdir("/e/d");
    open_h("open after parent removed", &h, O_RDONLY);
    printf("TEST PASS fhconn\n");
    return 0;
}
