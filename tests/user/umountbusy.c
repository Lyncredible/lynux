// umount(2) of a mount in use fails with EBUSY (MNT_FORCE too): an open
// file (also O_PATH, a directory, or unlinked), a working directory, a
// file mapping, another process's fd, a process chrooted into it, a busy
// submount. MNT_DETACH still detaches it, and a file stays usable. A file
// open through one bind mount doesn't hold another. Compared against Linux
// (tools/linux-ref.sh).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                         \
    do {                                                                                 \
        if (!(c)) {                                                                      \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);        \
            fails++;                                                                     \
        }                                                                                \
    } while (0)

#define BUSY(p) (umount(p) == -1 && errno == EBUSY)

static void mnt(void) {
    mkdir("/m", 0755);
    CHECK(mount("tmpfs", "/m", "tmpfs", 0, NULL) == 0);
}

int main(void) {
    int fd;
    char b;

    mnt();
    fd = open("/m/f", O_CREAT | O_RDWR, 0644);
    CHECK(BUSY("/m"));
    CHECK(umount2("/m", MNT_FORCE) == -1 && errno == EBUSY);
    close(fd);
    CHECK(umount("/m") == 0);
    mnt();
    fd = open("/m", O_PATH);
    CHECK(BUSY("/m"));
    close(fd);
    fd = open("/m", O_RDONLY | O_DIRECTORY);
    CHECK(BUSY("/m"));
    close(fd);
    fd = open("/m/f", O_CREAT | O_RDWR, 0644);
    unlink("/m/f");
    CHECK(BUSY("/m"));
    close(fd);
    CHECK(umount("/m") == 0);
    printf("files ok\n");

    mnt();
    CHECK(chdir("/m") == 0);
    CHECK(BUSY("/m"));
    CHECK(chdir("/") == 0);
    fd = open("/m/f", O_CREAT | O_RDWR, 0644);
    CHECK(ftruncate(fd, 4096) == 0);
    void *p = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    CHECK(BUSY("/m"));
    munmap(p, 4096);
    CHECK(umount("/m") == 0);
    printf("cwd and mappings ok\n");

    int up[2], down[2];
    CHECK(pipe(up) == 0 && pipe(down) == 0);
    mnt();
    pid_t c = fork();
    if (c == 0) {
        open("/m/g", O_CREAT | O_RDWR, 0644);
        write(up[1], "x", 1);
        read(down[0], &b, 1);
        _exit(0);
    }
    read(up[0], &b, 1);
    CHECK(BUSY("/m"));
    write(down[1], "y", 1);
    waitpid(c, 0, 0);
    CHECK(umount("/m") == 0);
    mnt();
    c = fork();
    if (c == 0) {
        chroot("/m");
        write(up[1], "x", 1);
        read(down[0], &b, 1);
        _exit(0);
    }
    read(up[0], &b, 1);
    CHECK(BUSY("/m"));
    write(down[1], "y", 1);
    waitpid(c, 0, 0);
    CHECK(umount("/m") == 0);
    printf("other processes ok\n");

    mnt();
    mkdir("/m/sub", 0755);
    CHECK(mount("tmpfs", "/m/sub", "tmpfs", 0, NULL) == 0);
    fd = open("/m/sub/f", O_CREAT | O_RDWR, 0644);
    CHECK(BUSY("/m/sub"));
    CHECK(BUSY("/m"));
    close(fd);
    CHECK(umount("/m/sub") == 0 && umount("/m") == 0);
    mnt();
    mkdir("/b", 0755);
    CHECK(mount("/m", "/b", NULL, MS_BIND, NULL) == 0);
    fd = open("/b/f", O_CREAT | O_RDWR, 0644);
    CHECK(umount("/m") == 0);
    CHECK(BUSY("/b"));
    CHECK(umount2("/b", MNT_DETACH) == 0);
    CHECK(write(fd, "x", 1) == 1);
    close(fd);
    printf("mounts ok\n");

    if (fails) return 1;
    printf("TEST PASS umountbusy\n");
    return 0;
}
