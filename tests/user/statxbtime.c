// statx STATX_BTIME: creation times on tmpfs (and the root), none on
// procfs or pipes; later changes leave it alone.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static long long ns(struct statx_timestamp t) { return t.tv_sec * 1000000000LL + t.tv_nsec; }
static long long now(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

// Whether `p` reports a btime, asked for all fields or none.
static void has(const char *label, int dfd, const char *p, int fl) {
    struct statx a, b;
    int ra = statx(dfd, p, fl, STATX_BTIME, &a), rb = statx(dfd, p, fl, 0, &b);
    printf("%s: btime %d, unasked %d\n", label, ra == 0 && (a.stx_mask & STATX_BTIME) != 0,
           rb == 0 && (b.stx_mask & STATX_BTIME) != 0);
}

static long long btime(const char *p) {
    struct statx s;
    if (statx(AT_FDCWD, p, 0, STATX_BTIME, &s) || !(s.stx_mask & STATX_BTIME))
        return -1;
    return ns(s.stx_btime);
}

int main(void) {
    mkdir("/t", 0755);
    if (mount("t", "/t", "tmpfs", 0, 0)) {
        perror("mount");
        return 1;
    }
    has("tmpfs root", AT_FDCWD, "/t", 0);
    long long t0 = now();
    int fd = open("/t/f", O_CREAT | O_RDWR, 0644);
    long long t1 = now();
    long long b = btime("/t/f");
    printf("file btime within creation: %d\n", b >= t0 - 10000000 && b <= t1 + 10000000);
    has("file", AT_FDCWD, "/t/f", 0);
    struct timespec d = {0, 20000000};
    nanosleep(&d, 0);
    write(fd, "x", 1);
    fchmod(fd, 0600);
    struct timespec ts[2] = {{1, 0}, {1, 0}};
    futimens(fd, ts);
    link("/t/f", "/t/g");
    rename("/t/g", "/t/h");
    printf("after write, chmod, utimes, link, rename: same %d\n", btime("/t/f") == b && btime("/t/h") == b);
    struct statx s;
    statx(fd, "", AT_EMPTY_PATH, STATX_BTIME, &s);
    printf("by fd: same %d\n", (s.stx_mask & STATX_BTIME) && ns(s.stx_btime) == b);
    mkdir("/t/d", 0755);
    symlink("f", "/t/l");
    mknod("/t/p", S_IFIFO | 0644, 0);
    has("dir", AT_FDCWD, "/t/d", 0);
    has("symlink", AT_FDCWD, "/t/l", AT_SYMLINK_NOFOLLOW);
    has("fifo", AT_FDCWD, "/t/p", 0);
    long long bl = btime("/t/d");
    printf("dir later than file: %d\n", bl > b);
    // A file made over the old name is new.
    unlink("/t/f");
    close(fd);
    close(open("/t/f", O_CREAT | O_RDWR, 0644));
    printf("recreated: later %d\n", btime("/t/f") > b);
    has("procfs", AT_FDCWD, "/proc/self/stat", 0);
    int p[2];
    pipe(p);
    struct statx ps;
    statx(p[0], "", AT_EMPTY_PATH, STATX_BTIME, &ps);
    printf("pipe: btime %d\n", (ps.stx_mask & STATX_BTIME) != 0);
    printf("TEST PASS statxbtime\n");
    return 0;
}
