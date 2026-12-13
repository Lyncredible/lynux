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

    puts("TEST PASS keyrings");
    return 0;
}
