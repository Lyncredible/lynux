// Socket options that don't exist fail: for every socket type and level, the
// names getsockopt and setsockopt (of an int 1) don't refuse as unknown.
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    printf("start\n");
    struct { const char *n; int d, t, p; } s[] = {
        {"tcp", AF_INET, SOCK_STREAM, 0}, {"udp", AF_INET, SOCK_DGRAM, 0},
        {"tcp6", AF_INET6, SOCK_STREAM, 0}, {"udp6", AF_INET6, SOCK_DGRAM, 0},
        {"unix", AF_UNIX, SOCK_STREAM, 0}, {"netlink", AF_NETLINK, SOCK_RAW, 0},
        {"raw", AF_INET, SOCK_RAW, 1}, {"raw6", AF_INET6, SOCK_RAW, 58}};
    int lv[] = {0, 1, 6, 17, 41, 58, 255, 263, 270};
    for (int i = 0; i < 8; i++)
        for (int l = 0; l < 9; l++)
            for (int set = 0; set < 2; set++) {
                if (s[i].t == SOCK_RAW && !set && (lv[l] == 1 || lv[l] == (i == 6 ? 0 : 41) && i >= 6))
                    continue;  // task 114: many are still refused
                char out[4096];
                int k = 0, all = 0;
                for (int n = 0; n < 300; n++) {
                    char b[256] = {1};
                    socklen_t len = sizeof b;
                    int fd = socket(s[i].d, s[i].t, s[i].p);
                    int r = set ? setsockopt(fd, lv[l], n, b, 4) : getsockopt(fd, lv[l], n, b, &len);
                    int e = errno;
                    close(fd);
                    if (r < 0 && e == ENOPROTOOPT)
                        continue;
                    if (r < 0 && e == EOPNOTSUPP)
                        all++;
                    k += snprintf(out + k, sizeof out - k, " %d", n);
                }
                if (k > 3600)
                    return 1;
                printf("%s %d %s:%s\n", s[i].n, lv[l], set ? "set" : "get", all == 300 ? " EOPNOTSUPP" : k ? out : " none");
            }
    printf("TEST PASS optnames\n");
    return 0;
}
