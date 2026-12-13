// Linux keyrings: add_key(2), request_key(2) and keyctl(2).
#define _GNU_SOURCE
#include <errno.h>
#include <linux/keyctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

static void described(long id, const char *want) {
    char b[256] = {0};
    long n = syscall(SYS_keyctl, KEYCTL_DESCRIBE, id, b, sizeof b);
    if (n <= 0 || strcmp(b, want) != 0) {
        printf("describe %ld: %ld '%s' want '%s'\n", id, n, b, want);
        exit(1);
    }
}

// Permission model: default masks, possession, depth, ownership and users.
static void perm_tests(void) {
    long sr = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL);
    CHECK(sr > 0);
    described(sr, "keyring;0;0;3f030000;_ses");
    described(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 0), "keyring;0;65534;1f3f0000;_uid.0");
    described(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_SESSION_KEYRING, 0), "keyring;0;65534;1f3f0000;_uid_ses.0");
    described(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_PROCESS_KEYRING, 1), "keyring;0;0;3f010000;_pid");
    long named = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, "perm_sess");
    CHECK(named > 0);
    described(named, "keyring;0;0;3f130000;perm_sess");
    long lk = syscall(SYS_add_key, "logon", "p:q", "x", 1, KEY_SPEC_SESSION_KEYRING);
    described(lk, "logon;0;0;3d010000;p:q");

    // Keyrings are created anew, displacing the old link; serials are not sequential.
    long r1 = syscall(SYS_add_key, "keyring", "dup", NULL, 0, KEY_SPEC_SESSION_KEYRING);
    long r2 = syscall(SYS_add_key, "keyring", "dup", NULL, 0, KEY_SPEC_SESSION_KEYRING);
    CHECK(r1 > 0 && r2 > 0 && r1 != r2);

    unsigned char caps[4] = {0};
    CHECK(syscall(SYS_keyctl, KEYCTL_CAPABILITIES, caps, sizeof caps) == 2 && caps[0] == 0xff && caps[1] == 0x07);
    CHECK(syscall(SYS_keyctl, KEYCTL_CAPABILITIES, NULL, 0) == 2);

    // Possession reaches 6 keyrings below the session keyring: a keyring at
    // depth 8 is not possessed, so adding to it needs user WRITE.
    long prev = r2;
    int depth = 0;
    for (; depth < 10; depth++) {
        char n[8];
        sprintf(n, "d%d", depth);
        long r = syscall(SYS_add_key, "keyring", n, NULL, 0, prev);
        if (r < 0)
            break;
        prev = r;
    }
    CHECK(depth == 7 && errno == EACCES);
    // The deepest one is still possessed (at depth 7), so it is visible.
    CHECK(syscall(SYS_keyctl, KEYCTL_DESCRIBE, prev, NULL, 0) > 0);

    // Permission 0: everything is refused, even for the owner.
    long k = syscall(SYS_add_key, "user", "pk", "data", 4, KEY_SPEC_SESSION_KEYRING);
    described(k, "user;0;0;3f010000;pk");
    ERR(syscall(SYS_keyctl, KEYCTL_SETPERM, k, 0x40000000), EINVAL);
    ERR(syscall(SYS_keyctl, KEYCTL_SETPERM, k, 0x40), EINVAL);
    CHECK(syscall(SYS_keyctl, KEYCTL_SETPERM, k, 0) == 0);
    ERR(syscall(SYS_keyctl, KEYCTL_READ, k, NULL, 0), EACCES);
    ERR(syscall(SYS_keyctl, KEYCTL_DESCRIBE, k, NULL, 0), EACCES);
    ERR(syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", "pk", 0), EACCES);
    ERR(syscall(SYS_keyctl, KEYCTL_UPDATE, k, "x", 1), EACCES);
    ERR(syscall(SYS_keyctl, KEYCTL_SET_TIMEOUT, k, 100), EACCES);
    ERR(syscall(SYS_keyctl, KEYCTL_SETPERM, k, 0x3f000000), EACCES);

    // Possessor SEARCH alone: possessed, so readable without READ.
    long k2 = syscall(SYS_add_key, "user", "pk2", "data", 4, KEY_SPEC_SESSION_KEYRING);
    CHECK(syscall(SYS_keyctl, KEYCTL_SETPERM, k2, 0x08010000) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_READ, k2, NULL, 0) == 4);
    described(k2, "user;0;0;08010000;pk2");
    ERR(syscall(SYS_keyctl, KEYCTL_UPDATE, k2, "x", 1), EACCES);
    CHECK(syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", "pk2", 0) == k2);

    // Root (CAP_SYS_ADMIN) may give a key away; it stays possessed.
    long k3 = syscall(SYS_add_key, "user", "pk3", "data", 4, KEY_SPEC_SESSION_KEYRING);
    CHECK(syscall(SYS_keyctl, KEYCTL_CHOWN, k3, -1, -1) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_CHOWN, k3, 1000, 5) == 0);
    described(k3, "user;1000;5;3f010000;pk3");
    CHECK(syscall(SYS_keyctl, KEYCTL_READ, k3, NULL, 0) == 4);

    // Another user: root's user-keyring key is neither possessed nor
    // granted to others.
    long uk = syscall(SYS_add_key, "user", "other", "data", 4, KEY_SPEC_USER_KEYRING);
    CHECK(uk > 0);
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(setresgid(1000, 1000, 1000) == 0 && setresuid(1000, 1000, 1000) == 0);
        ERR(syscall(SYS_keyctl, KEYCTL_READ, uk, NULL, 0), EACCES);
        ERR(syscall(SYS_keyctl, KEYCTL_DESCRIBE, uk, NULL, 0), EACCES);
        ERR(syscall(SYS_keyctl, KEYCTL_REVOKE, uk), EACCES);
        ERR(syscall(SYS_keyctl, KEYCTL_CHOWN, uk, 1000, -1), EACCES);
        ERR(syscall(SYS_keyctl, KEYCTL_SETPERM, uk, 0x3f3f3f3f), EACCES);
        ERR(syscall(SYS_keyctl, KEYCTL_LINK, uk, KEY_SPEC_USER_KEYRING), EACCES);
        ERR(syscall(SYS_keyctl, KEYCTL_UNLINK, uk, KEY_SPEC_USER_KEYRING), ENOENT);
        ERR(syscall(SYS_keyctl, KEYCTL_INVALIDATE, uk), EACCES);
        ERR(syscall(SYS_keyctl, KEYCTL_SET_TIMEOUT, uk, 5), EACCES);
        ERR(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, uk, 0), EACCES);
        described(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 0), "keyring;1000;65534;1f3f0000;_uid.1000");
        // The inherited session keyring is possessed: its keys are usable.
        CHECK(syscall(SYS_keyctl, KEYCTL_READ, k3, NULL, 0) == 4);
        // perm_sess grants user 0 no SEARCH, so joining it creates a new one.
        long j = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, "perm_sess");
        CHECK(j > 0 && j != named);
        described(j, "keyring;1000;1000;3f130000;perm_sess");
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("perm ok");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    // Special keyrings: thread/process lazy creation, session/user/user-session.
    ERR(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_THREAD_KEYRING, 0), ENOKEY);
    long tr = syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_THREAD_KEYRING, 1);
    CHECK(tr > 0 && syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_THREAD_KEYRING, 0) == tr);

    ERR(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_PROCESS_KEYRING, 0), ENOKEY);
    long pr = syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_PROCESS_KEYRING, 1);
    CHECK(pr > 0 && pr != tr);

    long ur = syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_KEYRING, 1);
    long usr = syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_USER_SESSION_KEYRING, 1);
    CHECK(ur > 0 && usr > 0);

    long sr1 = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL);
    CHECK(sr1 > 0 && syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0) == sr1);
    long sr2 = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, "lynux_sess");
    CHECK(sr2 > 0 && sr2 != sr1);
    CHECK(syscall(SYS_keyctl, KEYCTL_SETPERM, sr2, 0x3f3f0000u) == 0);
    // Joining the session keyring we are already in returns 0.
    CHECK(syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, "lynux_sess") == 0);
    puts("rings ok");

    // add_key / read / update / describe / logon.
    ERR(syscall(SYS_add_key, "bogus", "x", "a", 1, KEY_SPEC_SESSION_KEYRING), ENODEV);
    ERR(syscall(SYS_add_key, "user", "empty", "", 0, KEY_SPEC_SESSION_KEYRING), EINVAL);
    ERR(syscall(SYS_add_key, "keyring", "badring", "x", 1, KEY_SPEC_SESSION_KEYRING), EINVAL);
    ERR(syscall(SYS_add_key, "logon", "nocolon", "sec", 3, KEY_SPEC_SESSION_KEYRING), EINVAL);

    long k = syscall(SYS_add_key, "user", "mykey", "secret123", 9, KEY_SPEC_SESSION_KEYRING);
    CHECK(k > 0);
    // Re-adding same (type, desc) in same keyring updates in place.
    CHECK(syscall(SYS_add_key, "user", "mykey", "updated", 7, KEY_SPEC_SESSION_KEYRING) == k);

    char buf[128] = {0};
    CHECK(syscall(SYS_keyctl, KEYCTL_READ, k, NULL, 0) == 7);
    CHECK(syscall(SYS_keyctl, KEYCTL_READ, k, buf, sizeof buf) == 7 && memcmp(buf, "updated", 7) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_UPDATE, k, "hello!", 6) == 0);
    memset(buf, 0, sizeof buf);
    // Short read on a user key returns full length without writing into buf.
    CHECK(syscall(SYS_keyctl, KEYCTL_READ, k, buf, 3) == 6 && buf[0] == 0);

    memset(buf, 0, sizeof buf);
    long dlen = syscall(SYS_keyctl, KEYCTL_DESCRIBE, k, buf, sizeof buf);
    CHECK(dlen == (long)strlen("user;0;0;3f010000;mykey") + 1);
    CHECK(strcmp(buf, "user;0;0;3f010000;mykey") == 0);

    // Logon keys are write-only (KEYCTL_READ -> EOPNOTSUPP).
    long lk = syscall(SYS_add_key, "logon", "app:secret", "pw", 2, KEY_SPEC_SESSION_KEYRING);
    CHECK(lk > 0);
    ERR(syscall(SYS_keyctl, KEYCTL_READ, lk, buf, sizeof buf), EOPNOTSUPP);
    puts("keys ok");

    // Keyrings: nested subring, link, cycle detection, search, request_key, move, unlink, clear.
    long sub = syscall(SYS_add_key, "keyring", "subring", NULL, 0, KEY_SPEC_SESSION_KEYRING);
    CHECK(sub > 0);
    ERR(syscall(SYS_keyctl, KEYCTL_UPDATE, sub, "x", 1), EOPNOTSUPP);
    ERR(syscall(SYS_keyctl, KEYCTL_LINK, sub, sub), EDEADLK);
    ERR(syscall(SYS_keyctl, KEYCTL_LINK, sr2, sub), EDEADLK);

    long nk = syscall(SYS_add_key, "user", "nested", "deep", 4, sub);
    CHECK(nk > 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", "nested", 0) == nk);
    ERR(syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", "missing", 0), ENOKEY);
    CHECK(syscall(SYS_request_key, "user", "nested", NULL, 0) == nk);
    ERR(syscall(SYS_request_key, "user", "missing", NULL, 0), ENOKEY);

    // Reading a keyring returns packed 32-bit child serials.
    int32_t ids[8] = {0};
    long rbytes = syscall(SYS_keyctl, KEYCTL_READ, sub, ids, sizeof ids);
    CHECK(rbytes == 4 && ids[0] == (int32_t)nk);

    // Move key from sub to process keyring; KEYCTL_MOVE_EXCL rejects duplicate.
    CHECK(syscall(SYS_keyctl, KEYCTL_MOVE, nk, sub, KEY_SPEC_PROCESS_KEYRING, 0) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_READ, sub, ids, sizeof ids) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_PROCESS_KEYRING, "user", "nested", 0) == nk);

    CHECK(syscall(SYS_keyctl, KEYCTL_LINK, k, sub) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_UNLINK, k, sub) == 0);
    ERR(syscall(SYS_keyctl, KEYCTL_UNLINK, k, sub), ENOENT);
    CHECK(syscall(SYS_keyctl, KEYCTL_CLEAR, KEY_SPEC_PROCESS_KEYRING) == 0);
    ERR(syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_PROCESS_KEYRING, "user", "nested", 0), ENOKEY);
    puts("search ok");

    // Capabilities, default reqkey keyring, timeout, revoke, invalidate, fork inheritance.
    unsigned char caps[8] = {0};
    CHECK(syscall(SYS_keyctl, KEYCTL_CAPABILITIES, caps, sizeof caps) >= 1 && (caps[0] & KEYCTL_CAPS0_CAPABILITIES));
    CHECK(syscall(SYS_keyctl, KEYCTL_SET_REQKEY_KEYRING, KEY_REQKEY_DEFL_NO_CHANGE) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_SET_REQKEY_KEYRING, KEY_REQKEY_DEFL_SESSION_KEYRING) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_SET_REQKEY_KEYRING, KEY_REQKEY_DEFL_NO_CHANGE) == KEY_REQKEY_DEFL_SESSION_KEYRING);

    // Fork inherits session keyring, not process/thread keyring.
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0) == sr2);
        ERR(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_PROCESS_KEYRING, 0), ENOKEY);
        ERR(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_THREAD_KEYRING, 0), ENOKEY);
        CHECK(syscall(SYS_request_key, "user", "mykey", NULL, 0) == k);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // Timeout expiry -> EKEYEXPIRED.
    long ek = syscall(SYS_add_key, "user", "expiring", "v", 1, KEY_SPEC_SESSION_KEYRING);
    CHECK(ek > 0 && syscall(SYS_keyctl, KEYCTL_SET_TIMEOUT, ek, 1) == 0);
    usleep(1200000);
    ERR(syscall(SYS_keyctl, KEYCTL_READ, ek, buf, sizeof buf), EKEYEXPIRED);

    // Revoke -> EKEYREVOKED; invalidate -> not found (ENOKEY or EKEYREVOKED pre-GC).
    CHECK(syscall(SYS_keyctl, KEYCTL_REVOKE, k) == 0);
    ERR(syscall(SYS_keyctl, KEYCTL_READ, k, buf, sizeof buf), EKEYREVOKED);
    ERR(syscall(SYS_keyctl, KEYCTL_UPDATE, k, "x", 1), EKEYREVOKED);
    ERR(syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", "mykey", 0), EKEYREVOKED);

    long ik = syscall(SYS_add_key, "user", "todel", "v", 1, KEY_SPEC_SESSION_KEYRING);
    CHECK(ik > 0 && syscall(SYS_keyctl, KEYCTL_INVALIDATE, ik) == 0);
    CHECK(syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING, "user", "todel", 0) == -1 &&
          (errno == ENOKEY || errno == EKEYREVOKED));
    puts("lifecycle ok");

    perm_tests();
    puts("TEST PASS keyrings");
    return 0;
}
