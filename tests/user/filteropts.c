// Socket filter option edge cases: SO_ATTACH_BPF optlen and lock checks, SO_GET_FILTER with none.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/filter.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif
static void res(const char *w, int r) { printf("%s: %d %s\n", w, r, r < 0 ? strerrorname_np(errno) : ""); }
int main(void) {
    printf("first\n");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    int fd = 0;
    long l8 = 0;
    res("bpf optlen 8", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &l8, 8));
    res("bpf optlen 3", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &fd, 3));
    int bad = 999;
    res("bpf bad fd", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &bad, 4));
    res("bpf non-bpf fd", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &fd, 4));
    res("reuseport ebpf optlen 8", setsockopt(s, SOL_SOCKET, 52, &l8, 8));
    res("reuseport ebpf bad fd", setsockopt(s, SOL_SOCKET, 52, &bad, 4));
    unsigned char buf[64];
    memset(buf, 0x5a, sizeof buf);
    socklen_t len = 7;
    res("get filter none", getsockopt(s, SOL_SOCKET, SO_GET_FILTER, buf, &len));
    printf("optlen %u buf0 %02x\n", len, buf[0]);
    int one = 1;
    res("lock", setsockopt(s, SOL_SOCKET, SO_LOCK_FILTER, &one, 4));
    res("bpf locked bad fd", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &bad, 4));
    res("bpf locked optlen 8", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &l8, 8));
    res("bpf locked non-bpf", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &fd, 4));
    res("reuseport ebpf locked bad fd", setsockopt(s, SOL_SOCKET, 52, &bad, 4));
    struct sock_filter f[] = {BPF_STMT(BPF_RET | BPF_K, 0xffff)};
    struct sock_fprog p = {1, f};
    res("cbpf locked", setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p));
    res("detach locked", setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &one, 4));
    printf("TEST PASS filteropts\n");
    return 0;
}
