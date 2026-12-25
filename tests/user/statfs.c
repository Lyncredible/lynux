// statfs(2), and stat's block size, device number and directory sizes, for
// each filesystem.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

static void line(const char *n, int r, struct statfs *s, struct stat *t) {
    if (r) {
        printf("%s: %s\n", n, strerrorname_np(errno));
        return;
    }
    printf("%s: type %lx bsize %ld frsize %ld blocks %d free %d files %d ffree %d namelen %ld flags %lx id %d, blksize %ld blocks %ld size %s major %d\n",
           n, s->f_type, s->f_bsize, s->f_frsize, s->f_blocks != 0, s->f_bfree != 0,
           s->f_files != 0, s->f_ffree != 0, s->f_namelen, s->f_flags,
           s->f_fsid.__val[0] != 0 || s->f_fsid.__val[1] != 0, (long)t->st_blksize,
           (long)t->st_blocks, t->st_size ? "some" : "0", major(t->st_dev));
}
static void path(const char *p) {
    struct statfs s;
    struct stat t;
    memset(&s, 0, sizeof s);
    int r = statfs(p, &s);
    if (!r)
        r = stat(p, &t);
    line(p, r, &s, &t);
}
static void fd(const char *n, int f) {
    struct statfs s;
    struct stat t;
    memset(&s, 0, sizeof s);
    int r = f < 0 ? -1 : fstatfs(f, &s);
    if (!r)
        r = fstat(f, &t);
    line(n, r, &s, &t);
}

static void sz(const char *n) {
    struct stat s;
    stat(n, &s);
    printf(" %ld", (long)s.st_size);
}
static void sizes(const char *p) {
    char q[80], r[80];
    printf("sizes of %s:", p);
    sz(p);
    for (int k = 0; k < 3; k++) {
        sprintf(q, "%s/file%d", p, k);
        close(open(q, O_CREAT | O_RDWR, 0600));
    }
    sz(p);
    sprintf(q, "%s/file1", p);
    unlink(q);
    sz(p);
    sprintf(q, "%s/d", p);
    if (mkdir(q, 0755) == 0) {
        sz(p);
        sz(q);
        sprintf(q, "%s/file2", p);
        sprintf(r, "%s/d/x", p);
        rename(q, r);
        sz(p);
    }
    puts("");
}

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

int main(int argc, char **argv) {
    if (argc > 1) {
        write(1, " again", 6);
        return 0;
    }
    setbuf(stdout, NULL);
    static const char *const fs[] = {"proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "ramfs", "cgroup2", "mqueue"};
    mkdir("/m", 0755);
    for (unsigned i = 0; i < sizeof fs / sizeof *fs; i++) {
        char p[64];
        snprintf(p, sizeof p, "/m/%s", fs[i]);
        mkdir(p, 0755);
        if (mount(fs[i], p, fs[i], 0, 0)) {
            printf("mount %s: %s\n", fs[i], strerrorname_np(errno));
            continue;
        }
        path(p);
    }
    path("/");
    path("/m/proc/self/stat");
    path("/m/proc/self/fd");
    path("/m/proc/sys/kernel/ostype");
    path("/m/sysfs/kernel");
    path("/m/sysfs/devices/system/cpu/online");
    path("/m/devtmpfs/null");
    path("/m/devpts/ptmx");
    path("/m/cgroup2/cgroup.procs");
    close(open("/m/tmpfs/f", O_CREAT | O_WRONLY, 0644));
    symlink("nowhere", "/m/tmpfs/l");
    mkfifo("/m/tmpfs/p", 0600);
    path("/m/tmpfs/f");
    path("/m/tmpfs/l");
    path("/m/tmpfs/p");
    fd("symlink itself", open("/m/tmpfs/l", O_PATH | O_NOFOLLOW));
    fd("fifo", open("/m/tmpfs/p", O_RDWR));
    path("/m/proc/self/ns/mnt");
    path("/missing");
    path("");
    int p[2];
    pipe(p);
    fd("pipe", p[0]);
    fd("socket", socket(AF_UNIX, SOCK_STREAM, 0));
    fd("eventfd", eventfd(0, 0));
    fd("epoll", epoll_create1(0));
    fd("memfd", memfd_create("x", 0));
    fd("pidfd", syscall(SYS_pidfd_open, getpid(), 0));
    fd("secretmem", syscall(SYS_memfd_secret, 0));
    fd("closed", 99);
    for (int k = 0; k < 7; k++) {
        static const int fl[] = {MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_NOATIME, MS_NODIRATIME, MS_STRICTATIME};
        struct statfs s;
        mount("t", "/m/ramfs", "tmpfs", fl[k], "size=1m,nr_inodes=50");
        statfs("/m/ramfs", &s);
        printf("mount flag %x: flags %lx, %ld blocks %ld free, %ld files %ld free\n", fl[k], s.f_flags,
               (long)s.f_blocks, (long)s.f_bfree, (long)s.f_files, (long)s.f_ffree);
        umount("/m/ramfs");
    }
    mkdir("/s", 0755);
    for (int k = 0; k < 3; k++) {
        mount("s", "/s", k == 0 ? "tmpfs" : k == 1 ? "ramfs" : "mqueue", 0, 0);
        sizes("/s");
        umount2("/s", MNT_DETACH);
    }
    printf("sizes of fd:");
    sz("/m/proc/self/fd");
    int nul = open("/", O_RDONLY);
    sz("/m/proc/self/fd");
    close(nul);
    sz("/m/proc/self/fd");
    sz("/m/proc/self/fdinfo");
    puts("");
    // Descriptors for the directory itself, dropped with the table locked.
    for (int k = 0; k < 4; k++) {
        printf("own fd %d:", k);
        pid_t kid = fork();
        if (kid == 0) {
            alarm(10);
            int w = open("/", O_RDONLY);
            if (k < 2) {
                struct rlimit rl = {w + 1, w + 1};
                setrlimit(RLIMIT_NOFILE, &rl);
                int r = open("/m/proc/self/fd", O_RDONLY | O_DIRECTORY | (k ? O_PATH : 0));
                printf(" %s", err(r));
            } else {
                printf(" watch %s", err(fcntl(w, F_NOTIFY, DN_CREATE | DN_MULTISHOT)));
                int d = open("/m/proc/self/fd", O_RDONLY | (k == 3 ? O_CLOEXEC : 0));
                if (k == 3) {
                    char *av[] = {"statfs", "again", 0};
                    execv("/m/proc/self/exe", av);
                }
                printf(", close %s", err(close(d)));
            }
            _exit(0);
        }
        int st;
        waitpid(kid, &st, 0);
        printf(", exit %x\n", st);
    }
    // Terminals past the first major number.
    struct rlimit many = {1024, 4096};
    setrlimit(RLIMIT_NOFILE, &many);
    int last = 0;
    for (int k = 0; k < 257; k++) {
        int f = open("/m/devpts/ptmx", O_RDWR | O_NOCTTY);
        if (f >= 0)
            ioctl(f, TIOCGPTN, &last);
    }
    printf("last terminal %d\n", last);
    path("/m/devpts/255");
    path("/m/devpts/256");
    struct statx x;
    statx(AT_FDCWD, "/m/proc/self", 0, STATX_BASIC_STATS, &x);
    printf("statx: blksize %d\n", x.stx_blksize);
    struct stat a, b;
    mount("a", "/m/ramfs", "ramfs", 0, 0);
    stat("/m/ramfs", &a);
    stat("/m/tmpfs", &b);
    printf("minors differ %d, above 0 %d\n", minor(a.st_dev) != minor(b.st_dev), minor(a.st_dev) > 0);
    puts("TEST PASS statfs");
}
