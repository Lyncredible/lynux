// sendmsg control data on unix sockets: header and length checks,
// SCM_RIGHTS limits, explicit SCM_CREDENTIALS and what the peer receives.
// Prints one line per case; the expected output is Linux 7.0's (as root).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)

static int s[2];
static union { struct cmsghdr h; unsigned char b[8192]; } ctrl;

// Send one byte with `len` bytes of control data; print the result, then
// drain what the peer got (descriptor count, credentials).
static void try(const char *name, size_t len, int pass) {
    struct iovec v = {"x", 1};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = len ? ctrl.b : NULL,
                       .msg_controllen = len};
    CHECK(setsockopt(s[1], SOL_SOCKET, SO_PASSCRED, &pass, sizeof pass) == 0);
    errno = 0;
    ssize_t n = sendmsg(s[0], &m, MSG_DONTWAIT);
    printf("%s: %zd %s", name, n, n < 0 ? strerrorname_np(errno) : "ok");
    if (n == 1) {
        union { struct cmsghdr h; unsigned char b[2048]; } rc;
        char x;
        struct iovec rv = {&x, 1};
        struct msghdr r = {.msg_iov = &rv, .msg_iovlen = 1, .msg_control = rc.b,
                           .msg_controllen = sizeof rc.b};
        CHECK(recvmsg(s[1], &r, MSG_DONTWAIT) == 1);
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&r); c; c = CMSG_NXTHDR(&r, c)) {
            if (c->cmsg_type == SCM_RIGHTS) {
                int k = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                printf(" fds=%d", k);
                for (int i = 0; i < k; i++) {
                    int fd;
                    memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof fd);
                    close(fd);
                }
            } else if (c->cmsg_type == SCM_CREDENTIALS) {
                struct ucred u;
                memcpy(&u, CMSG_DATA(c), sizeof u);
                printf(" cred=%s,%u,%u", u.pid == getpid() ? "self" : u.pid == 1 ? "1" : "other", u.uid, u.gid);
            }
        }
        printf(" flags=%#x", r.msg_flags);
    }
    printf("\n");
}

static struct cmsghdr *hdr(size_t off, int level, int type, size_t len) {
    struct cmsghdr *c = (struct cmsghdr *)(ctrl.b + off);
    c->cmsg_level = level;
    c->cmsg_type = type;
    c->cmsg_len = len;
    return c;
}

static void rights(size_t off, int n, size_t len) {
    struct cmsghdr *c = hdr(off, SOL_SOCKET, SCM_RIGHTS, len);
    for (int i = 0; i < n; i++)
        memcpy(CMSG_DATA(c) + i * sizeof(int), &s[0], sizeof(int));
}

static void cred(size_t off, pid_t pid, uid_t uid, gid_t gid, size_t len) {
    struct ucred u = {pid, uid, gid};
    memcpy(CMSG_DATA(hdr(off, SOL_SOCKET, SCM_CREDENTIALS, len)), &u, sizeof u);
}

static void run(int type, const char *t) {
    CHECK(socketpair(AF_UNIX, type, 0, s) == 0);
    char name[64];
#define T(n, len, pass) (snprintf(name, sizeof name, "%s %s", t, n), try(name, len, pass))
    memset(&ctrl, 0, sizeof ctrl);
    T("none", 0, 0);
    T("short-buffer", 8, 0);
    rights(0, 1, CMSG_LEN(sizeof(int)));
    T("one-fd", CMSG_SPACE(sizeof(int)), 0);
    T("one-fd-unpadded", CMSG_LEN(sizeof(int)), 0);
    rights(0, 0, CMSG_LEN(0));
    T("zero-fds", CMSG_LEN(0), 0);
    rights(0, 1, CMSG_LEN(sizeof(int)) + 2);
    T("odd-len", CMSG_SPACE(sizeof(int)) + 8, 0);
    hdr(0, SOL_SOCKET, SCM_RIGHTS, 8);
    T("len-below-header", CMSG_SPACE(sizeof(int)), 0);
    rights(0, 1, CMSG_LEN(sizeof(int)));
    T("len-past-buffer", CMSG_LEN(sizeof(int)) - 1, 0);
    rights(0, 253, CMSG_LEN(253 * sizeof(int)));
    T("253-fds", CMSG_SPACE(253 * sizeof(int)), 0);
    rights(0, 254, CMSG_LEN(254 * sizeof(int)));
    T("254-fds", CMSG_SPACE(254 * sizeof(int)), 0);
    rights(0, 1, CMSG_LEN(sizeof(int)));
    { int bad = 999; memcpy(CMSG_DATA(&ctrl.h), &bad, sizeof bad); }
    T("bad-fd", CMSG_SPACE(sizeof(int)), 0);
    rights(0, 1, CMSG_LEN(sizeof(int)));
    rights(CMSG_SPACE(sizeof(int)), 1, CMSG_LEN(sizeof(int)));
    T("two-rights", 2 * CMSG_SPACE(sizeof(int)), 0);
    hdr(0, SOL_SOCKET, 99, CMSG_LEN(4));
    T("unknown-type", CMSG_SPACE(4), 0);
    hdr(0, 0 /* SOL_IP */, 1, CMSG_LEN(4));
    T("other-level", CMSG_SPACE(4), 0);
    cred(0, getpid(), 0, 0, CMSG_LEN(sizeof(struct ucred)));
    T("cred-self", CMSG_SPACE(sizeof(struct ucred)), 1);
    T("cred-nopass", CMSG_SPACE(sizeof(struct ucred)), 0);
    cred(0, getpid(), 1234, 5678, CMSG_LEN(sizeof(struct ucred)));
    T("cred-ids", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, 1, 0, 0, CMSG_LEN(sizeof(struct ucred)));
    T("cred-pid1", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, 99999, 0, 0, CMSG_LEN(sizeof(struct ucred)));
    T("cred-nopid", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, getpid(), 0, 0, CMSG_LEN(sizeof(struct ucred)) - 4);
    T("cred-short", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, getpid(), -1, 0, CMSG_LEN(sizeof(struct ucred)));
    T("cred-uid-1", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, getpid(), 7, 8, CMSG_LEN(sizeof(struct ucred)));
    rights(CMSG_SPACE(sizeof(struct ucred)), 1, CMSG_LEN(sizeof(int)));
    T("cred-then-fd", CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int)), 1);
    close(s[0]);
    close(s[1]);
}

// Without privileges: the default credentials are the real ids; explicit
// ones must be the sender's own (real, effective or saved).
static void user(void) {
    CHECK(setresgid(5, 6, 7) == 0 && setresuid(1000, 1001, 1002) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, s) == 0);
    char name[64];
    const char *t = "user";
    memset(&ctrl, 0, sizeof ctrl);
    T("default", 0, 1);
    cred(0, getpid(), 1002, 6, CMSG_LEN(sizeof(struct ucred)));
    T("saved-uid", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, getpid(), 0, 5, CMSG_LEN(sizeof(struct ucred)));
    T("root-uid", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, getpid(), 1000, 0, CMSG_LEN(sizeof(struct ucred)));
    T("root-gid", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, 1, 1000, 5, CMSG_LEN(sizeof(struct ucred)));
    T("pid1", CMSG_SPACE(sizeof(struct ucred)), 1);
    cred(0, 99999, 1000, 5, CMSG_LEN(sizeof(struct ucred)));
    T("nopid", CMSG_SPACE(sizeof(struct ucred)), 1);
    struct ucred pc;
    socklen_t l = sizeof pc;
    CHECK(getsockopt(s[0], SOL_SOCKET, SO_PEERCRED, &pc, &l) == 0);
    printf("user peercred %s,%u,%u\n", pc.pid == getpid() ? "self" : "other", pc.uid, pc.gid);
    // An unconnected socket: no peer, pid 0 and ids -1.
    int u = socket(AF_UNIX, SOCK_STREAM, 0);
    l = sizeof pc;
    CHECK(getsockopt(u, SOL_SOCKET, SO_PEERCRED, &pc, &l) == 0);
    printf("user peercred-unconnected %d,%d,%d\n", pc.pid, (int)pc.uid, (int)pc.gid);
}

int main(void) {
    // In a child, so pid 1 is another process (this may run as init).
    setvbuf(stdout, NULL, _IONBF, 0);
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        run(SOCK_DGRAM, "dgram");
        run(SOCK_STREAM, "stream");
        user();
        _exit(0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("TEST PASS cmsgsend\n");
    return 0;
}
