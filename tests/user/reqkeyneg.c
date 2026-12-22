// request_key with callout info and no /sbin/request-key: the upcall
// fails, and a negative key is left in the destination keyring.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define KEY_SPEC_SESSION_KEYRING -3
#define KEYCTL_JOIN_SESSION_KEYRING 1
#define KEYCTL_DESCRIBE 6
#define KEYCTL_READ 11
#define KEYCTL_SEARCH 10

static long kc(long op, long a, long b, long c, long d) { return syscall(SYS_keyctl, op, a, b, c, d); }
static long rk(const char *t, const char *d, const char *info, int dest) {
    return syscall(SYS_request_key, t, d, info, dest);
}

// Keys linked in keyring `k`: their descriptions.
static void list(const char *label, long k) {
    int ids[16];
    long n = kc(KEYCTL_READ, k, (long)ids, sizeof ids, 0);
    printf("%s: %ld keys", label, n < 0 ? n : n / 4);
    for (int i = 0; n > 0 && i < n / 4; i++) {
        char d[256];
        long m = kc(KEYCTL_DESCRIBE, ids[i], (long)d, sizeof d, 0);
        printf(" [%s]", m > 0 ? d : "?");
    }
    printf("\n");
}

static void procline(const char *desc) {
    FILE *f = fopen("/proc/keys", "r");
    char l[512];
    while (f && fgets(l, sizeof l, f))
        if (strstr(l, desc)) {
            // serial flags usage timeout perm uid gid type description
            char serial[32], flags[16], use[16], tmo[16], perm[16], uid[16], gid[16], type[32];
            if (sscanf(l, "%31s %15s %15s %15s %15s %15s %15s %31s", serial, flags, use, tmo, perm, uid,
                       gid, type) == 8)
                // 60 s from now: "1m", or "59s" past a second boundary.
                printf("/proc/keys %s: flags %s timeout about 1m %d perm %s type %s %s", desc, flags,
                       !strcmp(tmo, "1m") || !strcmp(tmo, "59s"), perm, type, strstr(l, desc));
        }
    if (f)
        fclose(f);
}

int main(void) {
    long s = kc(KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0);
    if (s < 0) {
        printf("join: errno %d\n", errno);
        return 1;
    }
    long r = rk("user", "nokey", 0, 0);
    printf("no callout: %ld errno %d\n", r, r < 0 ? errno : 0);
    list("session after", KEY_SPEC_SESSION_KEYRING);
    r = rk("user", "nokey", "info", 0);
    printf("callout: %ld errno %d\n", r, r < 0 ? errno : 0);
    list("session after callout", KEY_SPEC_SESSION_KEYRING);
    procline("nokey");
    r = rk("user", "nokey", 0, 0);
    printf("again, no callout: %ld errno %d\n", r, r < 0 ? errno : 0);
    r = rk("user", "nokey", "info", 0);
    printf("again, callout: %ld errno %d\n", r, r < 0 ? errno : 0);
    list("session now", KEY_SPEC_SESSION_KEYRING);
    r = kc(KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, (long)"user", (long)"nokey", 0);
    printf("search: %ld errno %d\n", r, r < 0 ? errno : 0);
    // An explicit destination keyring.
    long d = syscall(SYS_add_key, "keyring", "dest", 0, 0, KEY_SPEC_SESSION_KEYRING);
    r = rk("user", "other", "info", d);
    printf("callout into dest: %ld errno %d\n", r, r < 0 ? errno : 0);
    list("dest", d);
    // A keyring type cannot be requested with callout info.
    r = rk("keyring", "kr", "info", 0);
    printf("keyring type with callout: %ld errno %d\n", r, r < 0 ? errno : 0);
    printf("TEST PASS reqkeyneg\n");
    return 0;
}
