// Namespace inode numbers and ids as Linux 7.0: PROC_*_INIT_INO for the
// initial namespaces, NS_GET_ID (1-8 for them, 11 up for new ones), listns,
// NS_GET_MNTNS_ID, NS_MNT_GET_INFO/NEXT/PREV and the pid translations.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(call, e) do { errno = 0; long r_ = (call); if (r_ != -1 || errno != (e)) { printf("FAIL line %d: %s = %ld errno %d, want %d\n", __LINE__, #call, r_, errno, e); exit(1); } } while (0)

#define NS_GET_MNTNS_ID _IOR(0xb7, 0x5, uint64_t)
#define NS_GET_PID_FROM_PIDNS _IOR(0xb7, 0x6, int)
#define NS_GET_TGID_FROM_PIDNS _IOR(0xb7, 0x7, int)
#define NS_GET_PID_IN_PIDNS _IOR(0xb7, 0x8, int)
#define NS_GET_TGID_IN_PIDNS _IOR(0xb7, 0x9, int)
struct mnt_ns_info { uint32_t size, nr_mounts; uint64_t mnt_ns_id; };
#define NS_MNT_GET_INFO _IOR(0xb7, 10, struct mnt_ns_info)
#define NS_MNT_GET_NEXT _IOR(0xb7, 11, struct mnt_ns_info)
#define NS_MNT_GET_PREV _IOR(0xb7, 12, struct mnt_ns_info)
#define NS_GET_ID _IOR(0xb7, 13, uint64_t)
struct ns_id_req { uint32_t size, spare; uint64_t ns_id; uint32_t ns_type, spare2; uint64_t user_ns_id; };

static int nsfd(const char *n) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/ns/%s", n);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    return fd;
}

static uint64_t id_of(const char *n) {
    int fd = nsfd(n);
    uint64_t v = 0;
    CHECK(ioctl(fd, NS_GET_ID, &v) == 0);
    close(fd);
    return v;
}

static long listns(uint32_t type, uint64_t user, uint64_t after, uint64_t *ids) {
    struct ns_id_req r = {sizeof r, 0, after, type, 0, user};
    return syscall(470, &r, ids, 64, 0);
}

static int mounts(void) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    int n = 0, c;
    CHECK(f);
    while ((c = fgetc(f)) != EOF) n += c == '\n';
    fclose(f);
    return n;
}

// Waits up to 2s for `type` to list `n` namespaces: one goes when its last
// reference is dropped, which can trail the reap or close (Linux frees
// namespaces from RCU callbacks and work queues).
static void settle(unsigned type, long n) {
    uint64_t ids[64];
    for (int i = 0; i < 200 && listns(type, 0, 0, ids) != n; i++)
        usleep(10000);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct { const char *name; unsigned long ino; uint64_t id; } init[] = {
        {"ipc", 4026531839, 1}, {"uts", 4026531838, 2}, {"user", 4026531837, 3}, {"pid", 4026531836, 4},
        {"cgroup", 4026531835, 5}, {"time", 4026531834, 6}, {"net", 4026531833, 7}, {"mnt", 4026531832, 8},
    };
    for (int i = 0; i < 8; i++) {
        struct stat st;
        char p[64], l[64], want[64];
        int fd = nsfd(init[i].name);
        CHECK(fstat(fd, &st) == 0 && st.st_ino == init[i].ino);
        snprintf(p, sizeof p, "/proc/self/ns/%s", init[i].name);
        ssize_t n = readlink(p, l, sizeof l - 1);
        CHECK(n > 0);
        l[n] = 0;
        snprintf(want, sizeof want, "%s:[%lu]", init[i].name, init[i].ino);
        CHECK(!strcmp(l, want));
        CHECK(id_of(init[i].name) == init[i].id);
        close(fd);
    }
    int m = nsfd("mnt"), u = nsfd("uts"), p = nsfd("pid");
    uint64_t v = 0;
    ERR(ioctl(m, NS_GET_ID, 8), EFAULT);
    CHECK(ioctl(m, NS_GET_MNTNS_ID, &v) == 0 && v == 8);
    ERR(ioctl(u, NS_GET_MNTNS_ID, &v), EINVAL);
    ERR(ioctl(m, NS_GET_MNTNS_ID, 8), EFAULT);
    puts("init ids ok");

    // New namespaces count up from 11, never reusing an id.
    for (uint64_t want = 11; want <= 12; want++) {
        int pp[2];
        CHECK(pipe(pp) == 0);
        if (fork() == 0) {
            CHECK(unshare(CLONE_NEWUTS) == 0);
            uint64_t got = id_of("uts");
            CHECK(write(pp[1], &got, sizeof got) == sizeof got);
            _exit(0);
        }
        uint64_t got = 0;
        CHECK(read(pp[0], &got, sizeof got) == sizeof got);
        wait(NULL);
        if (got != want) printf("new uts id %llu, want %llu\n", (unsigned long long)got, (unsigned long long)want);
        CHECK(got == want);
        close(pp[0]);
        close(pp[1]);
    }
    puts("new ids ok");

    // listns: ids ascending; the initial user namespace has no owner.
    uint64_t ids[64];
    long n = listns(0, 0, 0, ids);
    CHECK(n >= 8);
    for (long i = 0; i < 8; i++) CHECK(ids[i] == (uint64_t)i + 1);
    n = listns(0, 3, 0, ids);
    CHECK(n >= 7 && ids[0] == 1 && ids[1] == 2 && ids[2] == 4);
    for (long i = 0; i < n; i++) CHECK(ids[i] != 3);
    CHECK(listns(0, (uint64_t)-1, 0, ids) == n);
    CHECK(listns(CLONE_NEWNET, 0, 0, ids) == 1 && ids[0] == 7);
    CHECK(listns(CLONE_NEWUSER, 0, 0, ids) == 1 && ids[0] == 3);
    CHECK(listns(0, 0, 7, ids) >= 1 && ids[0] == 8);
    puts("listns ok");

    // listns sees namespaces while a task or an open file holds them.
    int hold[2], gone[2];
    CHECK(pipe(hold) == 0 && pipe(gone) == 0);
    pid_t holder = fork();
    if (holder == 0) {
        char c;
        CHECK(unshare(CLONE_NEWUSER) == 0);
        uint64_t id = id_of("user");
        CHECK(write(hold[1], &id, sizeof id) == sizeof id);
        CHECK(read(gone[0], &c, 1) == 1);
        _exit(0);
    }
    uint64_t held = 0;
    CHECK(read(hold[0], &held, sizeof held) == sizeof held);
    n = listns(0, 0, 0, ids);
    CHECK(n >= 9 && ids[n - 1] == held);
    CHECK(listns(CLONE_NEWUSER, 0, 0, ids) == 2 && ids[0] == 3 && ids[1] == held);
    CHECK(listns(0, held, 0, ids) == 0);
    CHECK(write(gone[1], "x", 1) == 1);
    waitpid(holder, NULL, 0);
    settle(CLONE_NEWUSER, 1);
    CHECK(listns(CLONE_NEWUSER, 0, 0, ids) == 1 && ids[0] == 3);
    ERR(listns(0, held, 0, ids), EINVAL);
    ERR(listns(0, 2, 0, ids), EINVAL);
    ERR(listns(0, 999, 0, ids), EINVAL);
    CHECK(listns(CLONE_NEWUSER, 3, 0, ids) == 0);
    struct ns_id_req r0 = {sizeof r0, 0, 0, 0, 0, 0};
    CHECK(syscall(470, &r0, NULL, 0, 0) == 0);
    ERR(syscall(470, &r0, (void *)8, 4, 0), EFAULT);

    holder = fork();
    if (holder == 0) {
        CHECK(unshare(CLONE_NEWUTS) == 0);
        CHECK(write(hold[1], "r", 1) == 1);
        pause();
        _exit(0);
    }
    char c;
    CHECK(read(hold[0], &c, 1) == 1);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/uts", holder);
    int ufd = open(path, O_RDONLY | O_CLOEXEC);
    CHECK(ufd >= 0 && ioctl(ufd, NS_GET_ID, &v) == 0);
    kill(holder, SIGKILL);
    waitpid(holder, NULL, 0);
    settle(CLONE_NEWUTS, 2); // those of the first test may linger
    CHECK(listns(CLONE_NEWUTS, 0, 0, ids) == 2 && ids[1] == v);
    close(ufd);
    settle(CLONE_NEWUTS, 1);
    CHECK(listns(CLONE_NEWUTS, 0, 0, ids) == 1 && ids[0] == 2);

    // Without CAP_SYS_ADMIN over the initial namespaces: one's own only.
    holder = fork();
    if (holder == 0) {
        CHECK(unshare(CLONE_NEWUSER) == 0 && unshare(CLONE_NEWUTS) == 0);
        uint64_t user = id_of("user"), uts = id_of("uts");
        long k = listns(0, 0, 0, ids);
        uint64_t want[] = {1, 4, 5, 6, 7, 8, user, uts};
        CHECK(k == 8 && !memcmp(ids, want, sizeof want));
        CHECK(listns(0, (uint64_t)-1, 0, ids) == 1 && ids[0] == uts);
        k = listns(0, 3, 0, ids);
        uint64_t want3[] = {1, 4, 5, 6, 7, 8, user};
        CHECK(k == 7 && !memcmp(ids, want3, sizeof want3));
        _exit(0);
    }
    int st;
    CHECK(waitpid(holder, &st, 0) == holder && st == 0);
    puts("listns live ok");

    struct mnt_ns_info mi;
    memset(&mi, 0xff, sizeof mi);
    CHECK(ioctl(m, NS_MNT_GET_INFO, &mi) == 0);
    CHECK(mi.size == 16 && mi.mnt_ns_id == 8 && (int)mi.nr_mounts == mounts());
    char big[24];
    memset(big, 0xff, sizeof big);
    CHECK(ioctl(m, _IOR(0xb7, 10, char[24]), big) == 0);
    // Only version 0's 16 bytes are written.
    CHECK(!memcmp(big, &mi, 16) && big[16] == (char)0xff && big[23] == (char)0xff);
    ERR(ioctl(m, _IOR(0xb7, 10, uint64_t), &v), ENOTTY);
    ERR(ioctl(u, NS_MNT_GET_INFO, &mi), EINVAL);
    ERR(ioctl(m, NS_MNT_GET_INFO, 8), EFAULT);
    ERR(ioctl(m, NS_MNT_GET_PREV, &mi), ENOENT);
    ERR(ioctl(m, _IO(0xb7, 0x30), 0), ENOTTY);

    // NEXT reaches a mount namespace another process holds; PREV comes back.
    int go[2], ready[2];
    CHECK(pipe(go) == 0 && pipe(ready) == 0);
    pid_t kid = fork();
    if (kid == 0) {
        char c;
        CHECK(unshare(CLONE_NEWNS) == 0);
        uint64_t id = id_of("mnt");
        CHECK(write(ready[1], &id, sizeof id) == sizeof id);
        CHECK(read(go[0], &c, 1) == 1);
        _exit(0);
    }
    uint64_t kid_id = 0;
    CHECK(read(ready[0], &kid_id, sizeof kid_id) == sizeof kid_id && kid_id > 8);
    int cur = m, found = -1;
    for (int i = 0; i < 8 && found < 0; i++) {
        int fd = ioctl(cur, NS_MNT_GET_NEXT, &mi);
        CHECK(fd >= 0 && mi.size == 16 && mi.mnt_ns_id > 8);
        CHECK(ioctl(fd, NS_GET_MNTNS_ID, &v) == 0 && v == mi.mnt_ns_id);
        CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
        if (mi.mnt_ns_id == kid_id) found = fd;
        cur = fd;
    }
    CHECK(found >= 0 && (int)mi.nr_mounts == mounts());
    int back = ioctl(found, NS_MNT_GET_PREV, &mi);
    CHECK(back >= 0 && mi.mnt_ns_id < kid_id && mi.mnt_ns_id >= 8);
    CHECK(write(go[1], "x", 1) == 1);
    waitpid(kid, NULL, 0);
    puts("mnt info ok");

    pid_t me = getpid();
    CHECK(ioctl(p, NS_GET_PID_FROM_PIDNS, me) == me);
    CHECK(ioctl(p, NS_GET_TGID_FROM_PIDNS, me) == me);
    CHECK(ioctl(p, NS_GET_PID_IN_PIDNS, me) == me);
    CHECK(ioctl(p, NS_GET_TGID_IN_PIDNS, 1) == 1);
    ERR(ioctl(p, NS_GET_PID_FROM_PIDNS, 99999), ESRCH);
    ERR(ioctl(p, NS_GET_PID_FROM_PIDNS, 0), ESRCH);
    ERR(ioctl(p, NS_GET_PID_FROM_PIDNS, -1), ESRCH);
    ERR(ioctl(p, NS_GET_TGID_IN_PIDNS, 99999), ESRCH);
    ERR(ioctl(u, NS_GET_PID_FROM_PIDNS, me), EINVAL);
    // A child pid namespace: its init is 1 there and its pid out here.
    CHECK(unshare(CLONE_NEWPID) == 0);
    // No namespace to open until its init exists.
    ERR(open("/proc/self/ns/pid_for_children", O_RDONLY), ENOENT);
    kid = fork();
    if (kid == 0) {
        pause();
        _exit(0);
    }
    int pc = nsfd("pid_for_children");
    CHECK(ioctl(pc, NS_GET_PID_IN_PIDNS, kid) == 1);
    CHECK(ioctl(pc, NS_GET_PID_FROM_PIDNS, 1) == kid);
    ERR(ioctl(pc, NS_GET_PID_IN_PIDNS, me), ESRCH);
    kill(kid, SIGKILL);
    waitpid(kid, NULL, 0);
    puts("pid translation ok");
    puts("TEST PASS nsids");
    return 0;
}
