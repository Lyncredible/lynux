// /proc/net/netlink: the header and a bound NETLINK_ROUTE socket's row,
// with the socket address and inode masked.
#include <linux/netlink.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

// Column where the inode starts.
static int ino_at(const char *l, unsigned long ino) {
    char n[32];
    snprintf(n, sizeof n, " %lu", ino);
    const char *p = strstr(l + 80, n);
    return p ? (int)(p - l) + 1 : -1;
}

static void show(const char *what, unsigned long ino) {
    FILE *f = fopen("/proc/net/netlink", "r");
    char l[256];
    if (!fgets(l, sizeof l, f))
        return;
    printf("%s header %s", what, l);
    while (fgets(l, sizeof l, f)) {
        unsigned long i;
        unsigned p, g;
        int e, r, w, d, k, dr;
        if (sscanf(l + 17, "%d %u %x %d %d %d %d %d %lu", &e, &p, &g, &r, &w, &d, &k, &dr, &i) == 9 && i == ino)
            printf("%s row eth=%d pid-is-tgid=%d groups=%x rmem=%d wmem=%d dump=%d locks=%d drops=%d ino-at=%d\n",
                   what, e, p == (unsigned)getpid(), g, r, w, d, k, dr, ino_at(l, i));
    }
    fclose(f);
}

int main(void) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct stat st;
    fstat(s, &st);
    struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = 5};
    bind(s, (struct sockaddr *)&a, sizeof a);
    socklen_t len = sizeof a;
    getsockname(s, (struct sockaddr *)&a, &len);
    show("bound", st.st_ino);
    // A dump request leaves a reply queued (Rmem).
    struct { struct nlmsghdr h; unsigned char fam[4]; } req = {
        {sizeof req, 18, NLM_F_REQUEST | NLM_F_DUMP, 1, 0}, {0}};
    send(s, &req, sizeof req, 0);
    usleep(100000);
    FILE *f = fopen("/proc/net/netlink", "r");
    char l[256];
    int queued = 0;
    while (fgets(l, sizeof l, f)) {
        unsigned long i;
        int rmem;
        if (sscanf(l + 17, "%*d %*u %*x %d %*d %*d %*d %*d %lu", &rmem, &i) == 2 && i == st.st_ino)
            queued = rmem > 0;
    }
    fclose(f);
    printf("queued %d\n", queued);
    close(s);
    printf("TEST PASS nlproc\n");
    return 0;
}
