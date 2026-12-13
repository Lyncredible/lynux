// Landlock (ABI 8): ruleset/rule/restrict checks, filesystem, network,
// scope and ptrace enforcement. Output is compared verbatim with Linux
// (tools/linux-ref.sh boots it with lsm=capability,landlock).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/types.h>

// Landlock UAPI (ABI 8), defined here: build hosts' headers may be older.
struct landlock_ruleset_attr {
    __u64 handled_access_fs, handled_access_net, scoped;
};
struct landlock_path_beneath_attr {
    __u64 allowed_access;
    __s32 parent_fd;
} __attribute__((packed));
struct landlock_net_port_attr {
    __u64 allowed_access, port;
};
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#define LANDLOCK_CREATE_RULESET_ERRATA (1U << 1)
#define LANDLOCK_RULE_PATH_BENEATH 1
#define LANDLOCK_RULE_NET_PORT 2
#define LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF (1U << 0)
#define LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON (1U << 1)
#define LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF (1U << 2)
#define LANDLOCK_RESTRICT_SELF_TSYNC (1U << 3)
#define LANDLOCK_ACCESS_FS_EXECUTE (1ULL << 0)
#define LANDLOCK_ACCESS_FS_WRITE_FILE (1ULL << 1)
#define LANDLOCK_ACCESS_FS_READ_FILE (1ULL << 2)
#define LANDLOCK_ACCESS_FS_READ_DIR (1ULL << 3)
#define LANDLOCK_ACCESS_FS_REMOVE_DIR (1ULL << 4)
#define LANDLOCK_ACCESS_FS_REMOVE_FILE (1ULL << 5)
#define LANDLOCK_ACCESS_FS_MAKE_CHAR (1ULL << 6)
#define LANDLOCK_ACCESS_FS_MAKE_DIR (1ULL << 7)
#define LANDLOCK_ACCESS_FS_MAKE_REG (1ULL << 8)
#define LANDLOCK_ACCESS_FS_MAKE_SOCK (1ULL << 9)
#define LANDLOCK_ACCESS_FS_MAKE_FIFO (1ULL << 10)
#define LANDLOCK_ACCESS_FS_MAKE_BLOCK (1ULL << 11)
#define LANDLOCK_ACCESS_FS_MAKE_SYM (1ULL << 12)
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)

// Result of a call: 0/1/2 as is, other successes as "fd", or the errno.
#define R(x) do { errno = 0; long _r = (x); if (_r < 0) printf("%-64s errno %d\n", #x, errno); \
    else printf("%-64s ok%s\n", #x, _r > 2 ? " fd" : ""); } while (0)
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)

static long cr(void *a, size_t s, unsigned f) { return syscall(444, a, s, f); }
static long ar(int fd, int t, void *a, unsigned f) { return syscall(445, fd, t, a, f); }
static long rs(int fd, unsigned f) { return syscall(446, fd, f); }

static int path_rule(int rfd, const char *p, __u64 access) {
    struct landlock_path_beneath_attr pb = {.allowed_access = access, .parent_fd = open(p, O_PATH)};
    int r = ar(rfd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0);
    close(pb.parent_fd);
    return r;
}

static void copy(const char *from, const char *to) {
    int a = open(from, O_RDONLY), b = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    char buf[65536];
    ssize_t n;
    CHECK(a >= 0 && b >= 0);
    while ((n = read(a, buf, sizeof buf)) > 0) CHECK(write(b, buf, n) == n);
    close(a);
    close(b);
}

static void args(void) {
    printf("version %ld errata %ld\n", cr(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION),
           cr(NULL, 0, LANDLOCK_CREATE_RULESET_ERRATA));
    R(cr(NULL, 0, 3));
    R(cr(NULL, 0, 4));
    R(cr(NULL, 8, 1));
    R(cr(NULL, 0, 0));
    R(cr((void *)1, 8, 0));
    struct landlock_ruleset_attr a = {0};
    R(cr(&a, sizeof a, 0));
    a.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE;
    R(cr(&a, 4, 0));
    R(cr(&a, 7, 0));
    R(cr(&a, 8, 0));
    R(cr(&a, sizeof a, 0));
    static char big[8192];
    memcpy(big, &a, sizeof a);
    R(cr(big, 100, 0));
    big[90] = 1;
    R(cr(big, 100, 0));
    big[90] = 0;
    R(cr(big, 4097, 0));
    a.handled_access_fs = 1ULL << 16;
    R(cr(&a, sizeof a, 0));
    a.handled_access_fs = 0;
    a.handled_access_net = 4;
    R(cr(&a, sizeof a, 0));
    a.handled_access_net = 0;
    a.scoped = 4;
    R(cr(&a, sizeof a, 0));
    a.scoped = LANDLOCK_SCOPE_SIGNAL;
    R(cr(&a, sizeof a, 0));
    a.scoped = 0;
    a.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP;
    R(cr(&a, sizeof a, 0));
    puts("args ok");
}

int main(int argc, char **argv) {
    if (argc > 1) {
        puts("exec ran");
        return 0;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    args();
    mkdir("/tmp", 01777);
    mkdir("/tmp/ll", 0755);
    mkdir("/tmp/ll/ok", 0755);
    mkdir("/tmp/ll/ok/sub", 0755);
    mkdir("/tmp/ll/no", 0755);
    close(open("/tmp/ll/ok/f", O_CREAT | O_WRONLY, 0644));
    close(open("/tmp/ll/no/f", O_CREAT | O_WRONLY, 0644));
    copy("/proc/self/exe", "/tmp/ll/ok/prog");
    copy("/proc/self/exe", "/tmp/ll/no/prog");
    CHECK(mknod("/tmp/ll/ok/null", S_IFCHR | 0666, makedev(1, 3)) == 0);

    struct landlock_ruleset_attr a = {
        .handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                             LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG |
                             LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REFER |
                             LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_EXECUTE |
                             LANDLOCK_ACCESS_FS_IOCTL_DEV | LANDLOCK_ACCESS_FS_MAKE_SYM,
        .handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
        .scoped = LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
    };
    int fd = cr(&a, sizeof a, 0);
    CHECK(fd >= 0);
    char l[64] = {0}, p[64];
    sprintf(p, "/proc/self/fd/%d", fd);
    CHECK(readlink(p, l, 63) > 0);
    struct stat st;
    CHECK(fstat(fd, &st) == 0);
    printf("link %s cloexec %d mode %o flags %o\n", l, fcntl(fd, F_GETFD), st.st_mode & 07777, fcntl(fd, F_GETFL));
    char b[8];
    R(read(fd, b, 8));
    R(write(fd, b, 8));

    struct landlock_path_beneath_attr pb = {0};
    pb.parent_fd = open("/tmp/ll/ok", O_PATH);
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    pb.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE;
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 1));
    R(ar(fd, 3, &pb, 0));
    R(ar(fd, 0, &pb, 0));
    R(ar(0, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    R(ar(99, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, NULL, 0));
    pb.allowed_access = LANDLOCK_ACCESS_FS_MAKE_DIR;
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    pb.allowed_access = 1ULL << 20;
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    int okfd = pb.parent_fd;
    pb.parent_fd = -1;
    pb.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE;
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    pb.parent_fd = open("/tmp/ll/ok/f", O_PATH);
    pb.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    pb.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    close(pb.parent_fd);
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    pb.parent_fd = pfd[0];
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    pb.parent_fd = fd;
    R(ar(fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0));
    close(okfd);
    R(path_rule(fd, "/tmp/ll/ok", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG |
                LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
                LANDLOCK_ACCESS_FS_EXECUTE));
    R(path_rule(fd, "/", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR));
    struct landlock_net_port_attr np = {LANDLOCK_ACCESS_NET_BIND_TCP, 8080};
    R(ar(fd, LANDLOCK_RULE_NET_PORT, &np, 0));
    np.port = 70000;
    R(ar(fd, LANDLOCK_RULE_NET_PORT, &np, 0));
    np.port = 0;
    R(ar(fd, LANDLOCK_RULE_NET_PORT, &np, 0));
    np.port = 1;
    np.allowed_access = 4;
    R(ar(fd, LANDLOCK_RULE_NET_PORT, &np, 0));
    np.allowed_access = 0;
    R(ar(fd, LANDLOCK_RULE_NET_PORT, &np, 0));
    R(rs(fd, 1 << 4));
    R(rs(pfd[0], 0));
    R(rs(99, 0));
    R(rs(-1, 0));
    R(rs(-1, LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF));
    R(rs(-1, LANDLOCK_RESTRICT_SELF_TSYNC));
    puts("rules ok");

    // Outside the domain: an abstract listener and an idle sibling.
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un su = {AF_UNIX};
    strcpy(su.sun_path + 1, "llsrv");
    socklen_t sl = offsetof(struct sockaddr_un, sun_path) + 6;
    CHECK(bind(srv, (void *)&su, sl) == 0 && listen(srv, 4) == 0);
    pid_t sib = fork();
    if (!sib) {
        pause();
        _exit(0);
    }
    if (!fork()) {
        CHECK(setgid(65534) == 0 && setuid(65534) == 0);
        R(rs(fd, 0));
        _exit(0);
    }
    wait(NULL);
    if (!fork()) {
        R(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        R(rs(fd, 0));
        R(open("/tmp/ll/ok/f", O_RDONLY));
        R(open("/tmp/ll/ok/f", O_RDWR));
        R(open("/tmp/ll/no/f", O_RDONLY));
        R(open("/tmp/ll/no/f", O_WRONLY));
        R(open("/tmp/ll/ok/g", O_CREAT | O_WRONLY, 0644));
        R(open("/tmp/ll/no/g", O_CREAT | O_WRONLY, 0644));
        R(mkdir("/tmp/ll/ok/d", 0755));
        R(symlink("f", "/tmp/ll/ok/s"));
        R(unlink("/tmp/ll/ok/g"));
        R(unlink("/tmp/ll/no/f"));
        R(rename("/tmp/ll/ok/f", "/tmp/ll/no/f2"));
        R(rename("/tmp/ll/ok/f", "/tmp/ll/ok/sub/f"));
        R(link("/tmp/ll/ok/f", "/tmp/ll/ok/f3"));
        R(link("/tmp/ll/ok/f", "/tmp/ll/ok/sub/f3"));
        R(truncate("/tmp/ll/ok/f", 0));
        R(truncate("/tmp/ll/no/f", 0));
        R(open("/tmp/ll/ok/f", O_WRONLY | O_TRUNC));
        R(open("/tmp/ll/ok", O_RDONLY | O_DIRECTORY));
        R(open("/tmp", O_RDONLY | O_DIRECTORY));
        R(open("/tmp/ll/no/f", O_PATH));
        R(access("/tmp/ll/no/f", W_OK));
        R(chmod("/tmp/ll/no/f", 0600));
        R(open("/proc/self/status", O_RDONLY));
        int nfd = open("/tmp/ll/ok/null", O_RDONLY);
        int n;
        R(ioctl(nfd, FIONREAD, &n));
        R(ioctl(nfd, FIOCLEX));
        R(ioctl(nfd, FIONBIO, &n));
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa = {AF_INET, htons(8080), {htonl(INADDR_LOOPBACK)}};
        R(bind(s, (void *)&sa, sizeof sa));
        int s2 = socket(AF_INET, SOCK_STREAM, 0);
        sa.sin_port = htons(8081);
        R(bind(s2, (void *)&sa, sizeof sa));
        sa.sin_port = htons(8080);
        R(connect(s2, (void *)&sa, sizeof sa));
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        sa.sin_port = htons(9000);
        R(bind(u, (void *)&sa, sizeof sa));
        R(kill(sib, 0));
        R(kill(getppid(), 0));
        R(kill(getpid(), 0));
        R(ptrace(PTRACE_ATTACH, sib, 0, 0));
        int us = socket(AF_UNIX, SOCK_STREAM, 0);
        R(connect(us, (void *)&su, sl));
        int own = socket(AF_UNIX, SOCK_STREAM, 0);
        strcpy(su.sun_path + 1, "llown");
        R(bind(own, (void *)&su, sl));
        R(listen(own, 1));
        int us2 = socket(AF_UNIX, SOCK_STREAM, 0);
        R(connect(us2, (void *)&su, sl));
        // A child stays in the domain; a nested layer restricts further.
        pid_t c = fork();
        if (!c) {
            R(kill(getppid(), 0));
            struct landlock_ruleset_attr x = {.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE};
            int xfd = cr(&x, sizeof x, 0);
            R(path_rule(xfd, "/tmp/ll/ok", LANDLOCK_ACCESS_FS_EXECUTE));
            R(rs(xfd, 0));
            R(kill(getppid(), 0));
            if (!fork()) {
                execl("/tmp/ll/no/prog", "prog", "x", (char *)NULL);
                printf("exec no: errno %d\n", errno);
                _exit(0);
            }
            wait(NULL);
            if (!fork()) {
                execl("/tmp/ll/ok/prog", "prog", "x", (char *)NULL);
                printf("exec ok: errno %d\n", errno);
                _exit(0);
            }
            wait(NULL);
            _exit(0);
        }
        waitpid(c, NULL, 0);
        int layers = 0;
        while (rs(fd, 0) == 0) layers++;
        printf("more layers %d errno %d\n", layers, errno);
        R(rs(-1, LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF));
        _exit(0);
    }
    wait(NULL);
    kill(sib, SIGKILL);
    waitpid(sib, NULL, 0);
    puts("enforce ok");
    puts("TEST PASS landlock");
    return 0;
}
