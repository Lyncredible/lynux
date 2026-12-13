// name_to_handle_at(2) / open_by_handle_at(2) on tmpfs: handle layout,
// EOVERFLOW sizing, mount IDs as in /proc/self/mountinfo, reopening,
// ESTALE for stale handles, and the error paths.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* Older guest headers lack these UAPI flags. */
#ifndef AT_HANDLE_FID
#define AT_HANDLE_FID 0x200
#endif
#ifndef AT_HANDLE_MNT_ID_UNIQUE
#define AT_HANDLE_MNT_ID_UNIQUE 0x001
#endif
#ifndef AT_HANDLE_CONNECTABLE
#define AT_HANDLE_CONNECTABLE 0x002
#endif

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

struct fh {
    unsigned bytes;
    int type;
    unsigned char h[128];
};

// The mount ID of the mount at `target` in /proc/self/mountinfo.
static int mountinfo_id(const char *target) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    CHECK(f);
    char line[512];
    int found = -1;
    while (fgets(line, sizeof line, f)) {
        int id, parent;
        char dev[32], root[256], mp[256];
        if (sscanf(line, "%d %d %31s %255s %255s", &id, &parent, dev, root, mp) == 5 && !strcmp(mp, target))
            found = id;
    }
    fclose(f);
    return found;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    mkdir("/fh", 0755);
    CHECK(mount("tmpfs", "/fh", "tmpfs", 0, NULL) == 0);
    int fd = open("/fh/file", O_CREAT | O_RDWR, 0644);
    CHECK(fd >= 0 && write(fd, "hello", 5) == 5);
    close(fd);
    CHECK(mkdir("/fh/dir", 0755) == 0);
    struct stat st;
    CHECK(stat("/fh/file", &st) == 0);

    // Layout: shmem handles are type 1, 12 bytes (generation, 64-bit inode).
    struct fh h = {.bytes = sizeof h.h};
    int mid = -1;
    CHECK(name_to_handle_at(AT_FDCWD, "/fh/file", (struct file_handle *)&h, &mid, 0) == 0);
    CHECK(h.bytes == 12 && h.type == 1);
    uint64_t ino;
    memcpy(&ino, h.h + 4, 8);
    CHECK(ino == st.st_ino);
    CHECK(mid > 0 && mid == mountinfo_id("/fh"));
    uint64_t umid = 0;
    struct fh h2 = {.bytes = sizeof h2.h};
    CHECK(name_to_handle_at(AT_FDCWD, "/fh/file", (struct file_handle *)&h2, (int *)&umid, AT_HANDLE_MNT_ID_UNIQUE) == 0);
    CHECK(umid != 0 && !memcmp(&h, &h2, 8 + 12));
    puts("encode ok");

    // Too small a buffer: EOVERFLOW with the needed size and FILEID_INVALID.
    struct fh small = {.bytes = 4};
    ERR(name_to_handle_at(AT_FDCWD, "/fh/file", (struct file_handle *)&small, &mid, 0), EOVERFLOW);
    CHECK(small.bytes == 12 && small.type == 255);
    struct fh big = {.bytes = 129};
    ERR(name_to_handle_at(AT_FDCWD, "/fh/file", (struct file_handle *)&big, &mid, 0), EINVAL);
    ERR(name_to_handle_at(AT_FDCWD, "/fh/file", (struct file_handle *)&h2, &mid, 0x8), EINVAL);
    ERR(name_to_handle_at(AT_FDCWD, "/fh/file", (struct file_handle *)&h2, &mid, AT_HANDLE_FID | 2), EINVAL);
    ERR(name_to_handle_at(AT_FDCWD, "/fh/missing", (struct file_handle *)&h2, &mid, 0), ENOENT);
    ERR(name_to_handle_at(AT_FDCWD, "", (struct file_handle *)&h2, &mid, 0), ENOENT);
    ERR(name_to_handle_at(AT_FDCWD, "/proc/self/status", (struct file_handle *)&h2, &mid, 0), EOPNOTSUPP);
    int dfd = open("/fh/dir", O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0);
    struct fh hd = {.bytes = sizeof hd.h};
    CHECK(name_to_handle_at(dfd, "", (struct file_handle *)&hd, &mid, AT_EMPTY_PATH) == 0 && hd.bytes == 12);
    puts("errors ok");

    // Reopen through the mount; the root fs is another superblock.
    int mfd = open("/fh", O_RDONLY | O_DIRECTORY);
    CHECK(mfd >= 0);
    int rfd = open_by_handle_at(mfd, (struct file_handle *)&h, O_RDONLY);
    CHECK(rfd >= 0);
    struct stat rst;
    char buf[8] = {0};
    CHECK(fstat(rfd, &rst) == 0 && rst.st_ino == st.st_ino && read(rfd, buf, 8) == 5 && !memcmp(buf, "hello", 5));
    close(rfd);
    int rd = open_by_handle_at(mfd, (struct file_handle *)&hd, O_RDONLY | O_DIRECTORY);
    CHECK(rd >= 0);
    CHECK(fstatat(rd, "..", &rst, 0) == 0);
    close(rd);
    ERR(open_by_handle_at(mfd, (struct file_handle *)&hd, O_WRONLY), EISDIR);
    ERR(open_by_handle_at(AT_FDCWD, (struct file_handle *)&h, O_RDONLY), ESTALE);
    struct fh bad = h;
    bad.h[0] ^= 1; // generation
    ERR(open_by_handle_at(mfd, (struct file_handle *)&bad, O_RDONLY), ESTALE);
    bad = h;
    bad.bytes = 0;
    ERR(open_by_handle_at(mfd, (struct file_handle *)&bad, O_RDONLY), EINVAL);
    bad.bytes = 129;
    ERR(open_by_handle_at(mfd, (struct file_handle *)&bad, O_RDONLY), EINVAL);
    puts("open ok");

    // Only CAP_DAC_READ_SEARCH may open by handle.
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(setresuid(1000, 1000, 1000) == 0);
        ERR(open_by_handle_at(mfd, (struct file_handle *)&h, O_RDONLY), EPERM);
        // Encoding needs no privilege.
        struct fh hu = {.bytes = sizeof hu.h};
        CHECK(name_to_handle_at(AT_FDCWD, "/fh/file", (struct file_handle *)&hu, &mid, 0) == 0);
        _exit(0);
    }
    int ws;
    CHECK(waitpid(pid, &ws, 0) == pid && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);

    // An unlinked file's handle is stale.
    CHECK(unlink("/fh/file") == 0);
    ERR(open_by_handle_at(mfd, (struct file_handle *)&h, O_RDONLY), ESTALE);
    puts("stale ok");

    puts("TEST PASS fhandle");
    return 0;
}
