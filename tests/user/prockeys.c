// /proc/keys and /proc/key-users for a known set of keys, serials replaced
// by names.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define KEY_SPEC_SESSION_KEYRING -3
static long add(const char *t, const char *d, const void *p, size_t n, long ring) {
    return syscall(SYS_add_key, t, d, p, n, ring);
}
static long ctl(int c, long a, long b, long d) { return syscall(SYS_keyctl, c, a, b, d, 0); }

int main(void) {
    long ses = ctl(1, (long)"ses1", 0, 0); // JOIN_SESSION_KEYRING
    long k1 = add("user", "k1", "abc", 3, ses);
    long r1 = add("keyring", "r1", NULL, 0, ses);
    long k2 = add("user", "k2", "hello", 5, r1);
    long k3 = add("user", "k3", "x", 1, ses);
    long k4 = add("user", "k4", "yy", 2, ses);
    ctl(15, k3, 120, 0); // SET_TIMEOUT
    ctl(3, k4, 0, 0);    // REVOKE
    ctl(5, k2, 0x3f010000, 0); // SETPERM
    // Viewable by others (but not linked where they can reach it).
    long k5 = add("user", "k5", "p", 1, r1);
    ctl(5, k5, 0x3f010001, 0);
    struct { long id; const char *name; } ids[] = {{ses, "SES"}, {k1, "K1"}, {r1, "R1"}, {k2, "K2"}, {k3, "K3"}, {k4, "K4"}};
    enum { N = sizeof ids / sizeof ids[0] };
    char seen[N][512] = {{0}};
    FILE *f = fopen("/proc/keys", "r");
    char l[512];
    while (fgets(l, sizeof l, f)) {
        unsigned long serial;
        sscanf(l, "%lx", &serial);
        for (unsigned i = 0; i < N; i++)
            if ((long)serial == ids[i].id)
                snprintf(seen[i], sizeof seen[i], "%s", l + 9);
    }
    fclose(f);
    for (unsigned i = 0; i < N; i++)
        printf("%-3s %s", ids[i].name, seen[i][0] ? seen[i] : "missing\n");
    // Counts include each system's own keys: only their relations show.
    f = fopen("/proc/key-users", "r");
    while (fgets(l, sizeof l, f)) {
        unsigned uid;
        int use, n, ni, qn, maxn, qb, maxb;
        if (sscanf(l, "%u: %d %d/%d %d/%d %d/%d", &uid, &use, &n, &ni, &qn, &maxn, &qb, &maxb) == 8)
            printf("users %u: use>=n:%d n=ni:%d qn>=6:%d max %d %d\n", uid, use >= n, n == ni, qn >= 6, maxn, maxb);
    }
    fclose(f);
    // Another user in its own session: root's keys are not viewable.
    pid_t pid = fork();
    if (pid == 0) {
        if (setgid(1000) || setuid(1000))
            _exit(1);
        long mine = ctl(1, (long)"ses2", 0, 0);
        long u1 = add("user", "u1", "zz", 2, mine);
        int vis = 0;
        char ul[2][512] = {{0}};
        f = fopen("/proc/keys", "r");
        while (fgets(l, sizeof l, f)) {
            unsigned long serial;
            sscanf(l, "%lx", &serial);
            for (unsigned i = 0; i < N; i++)
                vis += (long)serial == ids[i].id;
            if ((long)serial == mine || (long)serial == u1)
                snprintf(ul[(long)serial == u1], sizeof ul[0], "%s", l + 9);
        }
        fclose(f);
        printf("user %suser %s", ul[0], ul[1]);
        printf("user sees root's %d\n", vis);
        f = fopen("/proc/key-users", "r");
        while (fgets(l, sizeof l, f)) {
            unsigned uid;
            int use, n, ni, qn, maxn, qb, maxb;
            if (sscanf(l, "%u: %d %d/%d %d/%d %d/%d", &uid, &use, &n, &ni, &qn, &maxn, &qb, &maxb) == 8 && uid == 1000)
                printf("users 1000: %d %d/%d %d/%d max %d %d\n", use, n, ni, qn, n, maxn, maxb);
        }
        fclose(f);
        // Count k5 (root's, viewable by others) in /proc/keys.
#define SEES_K5(what)                                                                          \
    do {                                                                                       \
        int k5n = 0;                                                                           \
        f = fopen("/proc/keys", "r");                                                          \
        while (fgets(l, sizeof l, f)) {                                                        \
            unsigned long serial;                                                              \
            sscanf(l, "%lx", &serial);                                                         \
            k5n += (long)serial == k5;                                                         \
            if (!strcmp(what, "ns") && ((long)serial == mine || (long)serial == u1))           \
                printf("ns %.7s %s", l + 9, l + 23); /* not the use count */                   \
        }                                                                                      \
        fclose(f);                                                                             \
        printf("%s sees k5 %d\n", what, k5n);                                                  \
    } while (0)
        SEES_K5("user");
        // In a user namespace mapping 1000 to 0: its keys show owner 0;
        // root's (unmapped there) are hidden, as is root in key-users.
        prctl(PR_SET_DUMPABLE, 1); // setuid cleared it; /proc/self/*_map need it
        if (unshare(CLONE_NEWUSER))
            _exit(2);
        const char *maps[][2] = {{"/proc/self/uid_map", "0 1000 1"}, {"/proc/self/setgroups", "deny"}, {"/proc/self/gid_map", "0 1000 1"}};
        for (int i = 0; i < 3; i++) {
            int fd = open(maps[i][0], O_WRONLY);
            if (fd < 0 || write(fd, maps[i][1], strlen(maps[i][1])) < 0)
                printf("map %s failed\n", maps[i][0]);
            close(fd);
        }
        SEES_K5("ns");
        f = fopen("/proc/key-users", "r");
        while (fgets(l, sizeof l, f)) {
            unsigned uid;
            int use, n, ni, qn, maxn, qb, maxb;
            if (sscanf(l, "%u: %d %d/%d %d/%d %d/%d", &uid, &use, &n, &ni, &qn, &maxn, &qb, &maxb) == 8)
                printf("ns users %u: %d %d/%d %d/%d max %d %d\n", uid, use, n, ni, qn, n, maxn, maxb);
        }
        fclose(f);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    printf("TEST PASS prockeys\n");
    return 0;
}
