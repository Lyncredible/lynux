// A deleted inode blocks a read-only superblock transition while referenced.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define M "/tmp/busy"
#define F M "/a"
#define G M "/b"
#define CHECK(x) do { if (!(x)) { perror(#x); return 1; } } while (0)

static const char *result(int r) { return r ? strerrorname_np(errno) : "ok"; }

static void check(const char *what) {
    int r = mount(NULL, M, NULL, MS_REMOUNT | MS_RDONLY, NULL);
    printf("%s: %s\n", what, result(r));
    if (!r && mount(NULL, M, NULL, MS_REMOUNT, NULL)) _exit(1);
}

int main(void) {
    setbuf(stdout, NULL);
    CHECK(!mkdir(M, 0755) && !mount("tmpfs", M, "tmpfs", 0, "size=1m"));
    int fd = open(F, O_CREAT | O_RDONLY, 0600);
    CHECK(fd >= 0 && !link(F, G) && !unlink(F));
    check("one link");
    CHECK(!unlink(G));
    check("last link");
    printf("bind remount: %s\n", result(mount(NULL, M, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
    CHECK(!mount(NULL, M, NULL, MS_REMOUNT | MS_BIND, NULL));
    int ctx = syscall(SYS_fspick, AT_FDCWD, M, 0);
    CHECK(ctx >= 0);
    CHECK(!syscall(SYS_fsconfig, ctx, FSCONFIG_SET_FLAG, "ro", NULL, 0));
    CHECK(!syscall(SYS_fsconfig, ctx, FSCONFIG_SET_STRING, "size", "2m", 0));
    printf("reconfigure: %s\n", result(syscall(SYS_fsconfig, ctx, FSCONFIG_CMD_RECONFIGURE, NULL, NULL, 0)));
    struct statfs st;
    CHECK(!statfs(M, &st));
    printf("blocks %lu readonly %d\n", (unsigned long)st.f_blocks, !!(st.f_flags & MS_RDONLY));
    close(ctx);
    close(fd);
    check("after close");
    CHECK(!mkdir(F, 0755));
    fd = open(F, O_PATH);
    CHECK(fd >= 0 && !rmdir(F));
    check("removed directory");
    close(fd);
    CHECK(!symlink("missing", F));
    fd = open(F, O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && !unlink(F));
    check("symlink path");
    close(fd);
    fd = open(F, O_CREAT | O_RDONLY, 0600);
    CHECK(fd >= 0 && !close(open(G, O_CREAT | O_RDONLY, 0600)) && !rename(G, F));
    check("replaced");
    close(fd);
    fd = open(F, O_RDONLY);
    CHECK(fd >= 0);
    void *p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(p != MAP_FAILED && !close(fd) && !unlink(F));
    check("mapping");
    CHECK(!munmap(p, 4096));
    check("after unmap");
    fd = open(M, O_TMPFILE | O_RDWR, 0600);
    CHECK(fd >= 0 && !linkat(fd, "", AT_FDCWD, F, AT_EMPTY_PATH));
    int held = open(F, O_RDONLY);
    CHECK(held >= 0 && !close(fd));
    check("linked tmpfile");
    CHECK(!unlink(F));
    check("unlinked again");
    close(held);
    check("released");
    puts("TEST PASS mntunlinked");
    return 0;
}
