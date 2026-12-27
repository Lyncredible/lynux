// TCP_INQ: what is left to read comes with each recvmsg.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static void rd(const char *what, int s, int n, int f, int room) {
    char b[100], c[100];
    struct iovec v = {b, n};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = room};
    int r = recvmsg(s, &m, f | MSG_DONTWAIT);
    printf("  %s: %d flags %x", what, r < 0 ? -errno : r, r < 0 ? 0 : m.msg_flags);
    if (r >= 0)
        for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
            printf(" [%d %d len %d: %d]", h->cmsg_level, h->cmsg_type, (int)h->cmsg_len, *(int *)CMSG_DATA(h));
    puts("");
}
int main() {
    unshare(CLONE_NEWNET);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    int one = 1, zero = 0;
    for (int k = 0; k < 2; k++) {
        printf("case: set on the %s\n", k ? "listener" : "connection");
        int l = socket(AF_INET, SOCK_STREAM, 0), x = socket(AF_INET, SOCK_STREAM, 0);
        ioctl(l, SIOCSIFFLAGS, &q);
        struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr = {htonl(0x7f000001)}};
        socklen_t n = sizeof at;
        bind(l, (void *)&at, n), listen(l, 5), getsockname(l, (void *)&at, &n);
        if (k) setsockopt(l, 6, 36, &one, 4);
        connect(x, (void *)&at, n);
        int a = accept(l, 0, 0);
        write(x, "0123456789", 10), usleep(20000);
        rd("before", a, 1, 0, 100);
        setsockopt(a, 6, 36, &one, 4);
        rd("one byte", a, 1, 0, 100);
        rd("peek", a, 3, MSG_PEEK, 100);
        rd("none", a, 0, 0, 100);
        rd("little room", a, 1, 0, 18);
        rd("no room", a, 1, 0, 0);
        send(x, "!", 1, MSG_OOB), usleep(20000);
        rd("with urgent data", a, 2, 0, 100);
        rd("the rest", a, 50, 0, 100);
        rd("nothing there", a, 5, 0, 100);
        write(x, "ab", 2), shutdown(x, SHUT_WR), usleep(20000);
        rd("before the end", a, 1, 0, 100);
        rd("last", a, 1, 0, 100);
        rd("at the end", a, 1, 0, 100);
        setsockopt(a, 6, 36, &zero, 4);
        rd("off", a, 1, 0, 100);
        close(a), close(x), close(l);
    }
    puts("TEST PASS tcpinq");
}
