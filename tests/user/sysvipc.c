// System V IPC: shared memory, semaphores (blocking, SEM_UNDO, EIDRM),
// message queues (type selection, truncation), permissions, /proc/sysvipc
// and IPC namespaces.
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

union semun {
    int val;
    struct semid_ds *buf;
    unsigned short *array;
};

static int status(pid_t p) {
    int st;
    CHECK(waitpid(p, &st, 0) == p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static int file_has(const char *path, const char *s) {
    static char buf[8192];
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    buf[n] = 0;
    fclose(f);
    return strstr(buf, s) != 0;
}

static void msleep(int ms) {
    struct timespec t = {0, ms * 1000000L};
    nanosleep(&t, 0);
}

static void t_shm(void) {
    const key_t key = 0x4c590001;
    shmctl(shmget(key, 0, 0), IPC_RMID, 0); // leftovers
    int id = shmget(key, 10000, IPC_CREAT | IPC_EXCL | 0640);
    CHECK(id >= 0);
    CHECK(shmget(key, 100, IPC_CREAT | IPC_EXCL | 0640) == -1 && errno == EEXIST);
    CHECK(shmget(key, 100, 0) == id);
    CHECK(shmget(key, 20000, 0) == -1 && errno == EINVAL);
    CHECK(shmget(0x4c59ffff, 100, 0) == -1 && errno == ENOENT);
    CHECK(shmget(IPC_PRIVATE, 0, IPC_CREAT) == -1 && errno == EINVAL);
    struct shmid_ds ds;
    CHECK(shmctl(id, IPC_STAT, &ds) == 0);
    CHECK(ds.shm_segsz == 10000 && ds.shm_nattch == 0 && (ds.shm_perm.mode & 0777) == 0640);
    CHECK(ds.shm_perm.__key == key && ds.shm_cpid == getpid() && ds.shm_ctime > 0);

    char *p = shmat(id, 0, 0);
    CHECK(p != (void *)-1);
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_nattch == 1 && ds.shm_lpid == getpid());
    CHECK(file_has("/proc/self/maps", "/SYSV4c590001"));
    char kbuf[16];
    snprintf(kbuf, sizeof kbuf, "%d", key);
    CHECK(file_has("/proc/sysvipc/shm", kbuf));
    strcpy(p, "parent");
    pid_t c = fork();
    if (c == 0) {
        // Inherited mapping, plus a second attachment that is read-only.
        char *q = shmat(id, 0, SHM_RDONLY);
        if (q == (void *)-1 || strcmp(q, "parent") != 0)
            _exit(2);
        struct shmid_ds d;
        if (shmctl(id, IPC_STAT, &d) != 0 || d.shm_nattch != 3)
            _exit(3);
        strcpy(p, "child");
        if (shmdt(q) != 0 || shmdt(q) != -1 || errno != EINVAL)
            _exit(4);
        _exit(0);
    }
    CHECK(status(c) == 0);
    CHECK(strcmp(p, "child") == 0);
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_nattch == 1);
    // Writing through a read-only attachment faults.
    c = fork();
    if (c == 0) {
        char *q = shmat(id, 0, SHM_RDONLY);
        q[0] = 'x';
        _exit(0);
    }
    CHECK(status(c) == 128 + SIGSEGV);
    // A fixed address; overlapping without SHM_REMAP fails.
    char *at = mmap(0, 65536, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(at != MAP_FAILED && munmap(at, 65536) == 0);
    char *q = shmat(id, at, 0);
    CHECK(q == at && strcmp(q, "child") == 0);
    CHECK(shmat(id, at, 0) == (void *)-1 && errno == EINVAL);
    CHECK(shmat(id, at + 1, 0) == (void *)-1 && errno == EINVAL);
    CHECK(shmat(id, at + 1, SHM_RND | SHM_REMAP) == at);
    CHECK(shmdt(at) == 0);

    // Removal is deferred while attached; the key is released at once.
    CHECK(shmctl(id, IPC_RMID, 0) == 0);
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && (ds.shm_perm.mode & SHM_DEST) && ds.shm_perm.__key == 0);
    CHECK(shmget(key, 100, 0) == -1 && errno == ENOENT);
    strcpy(p, "still");
    CHECK(shmdt(p) == 0);
    CHECK(shmctl(id, IPC_STAT, &ds) == -1 && errno == EINVAL);

    // shmdt after the attachment's first page was unmapped (Linux finds
    // the rest by its offset from addr).
    id = shmget(IPC_PRIVATE, 3 * 4096, IPC_CREAT | 0600);
    CHECK(id >= 0);
    char *a3 = shmat(id, 0, 0);
    CHECK(a3 != (void *)-1);
    CHECK(munmap(a3, 4096) == 0);
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_nattch == 1);
    CHECK(shmdt(a3 + 1) == -1 && errno == EINVAL);
    CHECK(shmdt(a3) == 0);
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_nattch == 0);
    CHECK(shmdt(a3) == -1 && errno == EINVAL);
    CHECK(shmctl(id, IPC_RMID, 0) == 0);

    struct shminfo si;
    CHECK(shmctl(0, IPC_INFO, (void *)&si) >= 0 && si.shmmni == 4096 && si.shmmin == 1);
    struct shm_info sinfo;
    CHECK(shmctl(0, SHM_INFO, (void *)&sinfo) >= 0);
}

static void t_shm_perm(void) {
    int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    CHECK(id >= 0);
    pid_t c = fork();
    if (c == 0) {
        if (setgid(1000) != 0 || setuid(1000) != 0)
            _exit(2);
        if (shmat(id, 0, 0) != (void *)-1 || errno != EACCES)
            _exit(3);
        if (shmctl(id, IPC_RMID, 0) != -1 || errno != EPERM)
            _exit(4);
        struct shmid_ds d;
        if (shmctl(id, IPC_STAT, &d) != -1 || errno != EACCES)
            _exit(5);
        _exit(0);
    }
    CHECK(status(c) == 0);
    // Handing the segment to uid 1000 lets it in.
    struct shmid_ds ds;
    CHECK(shmctl(id, IPC_STAT, &ds) == 0);
    ds.shm_perm.uid = 1000;
    CHECK(shmctl(id, IPC_SET, &ds) == 0);
    c = fork();
    if (c == 0) {
        if (setgid(1000) != 0 || setuid(1000) != 0)
            _exit(2);
        if (shmat(id, 0, 0) == (void *)-1)
            _exit(3);
        _exit(shmctl(id, IPC_RMID, 0) == 0 ? 0 : 4);
    }
    CHECK(status(c) == 0);
}

static void t_sem(void) {
    int id = semget(IPC_PRIVATE, 3, IPC_CREAT | 0600);
    CHECK(id >= 0);
    CHECK(semget(IPC_PRIVATE, 0, IPC_CREAT) == -1 && errno == EINVAL);
    CHECK(semctl(id, 0, GETVAL) == 0);
    CHECK(semctl(id, 1, SETVAL, (union semun){.val = 5}) == 0 && semctl(id, 1, GETVAL) == 5);
    CHECK(semctl(id, 1, GETPID) == getpid());
    CHECK(semctl(id, 0, SETVAL, (union semun){.val = 32768}) == -1 && errno == ERANGE);
    CHECK(semctl(id, 3, GETVAL) == -1 && errno == EINVAL);
    unsigned short all[3] = {1, 2, 3}, got[3];
    CHECK(semctl(id, 0, SETALL, (union semun){.array = all}) == 0);
    CHECK(semctl(id, 0, GETALL, (union semun){.array = got}) == 0 && got[0] == 1 && got[2] == 3);
    struct semid_ds ds;
    CHECK(semctl(id, 0, IPC_STAT, (union semun){.buf = &ds}) == 0 && ds.sem_nsems == 3);

    // Atomic: either both apply or neither.
    struct sembuf two[2] = {{0, -1, IPC_NOWAIT}, {1, -5, IPC_NOWAIT}};
    CHECK(semop(id, two, 2) == -1 && errno == EAGAIN && semctl(id, 0, GETVAL) == 1);
    struct sembuf bad = {3, 1, 0};
    CHECK(semop(id, &bad, 1) == -1 && errno == EFBIG);
    struct sembuf over = {2, 32767, 0};
    CHECK(semop(id, &over, 1) == -1 && errno == ERANGE);
    struct timespec ts = {0, 50000000};
    struct sembuf zero = {0, 0, 0};
    CHECK(semtimedop(id, &zero, 1, &ts) == -1 && errno == EAGAIN);

    // A blocked P is counted and woken by V.
    CHECK(semctl(id, 0, SETVAL, (union semun){.val = 0}) == 0);
    pid_t c = fork();
    if (c == 0) {
        struct sembuf p = {0, -1, 0};
        _exit(semop(id, &p, 1) == 0 ? 0 : 1);
    }
    for (int i = 0; i < 200 && semctl(id, 0, GETNCNT) != 1; i++)
        msleep(5);
    CHECK(semctl(id, 0, GETNCNT) == 1);
    struct sembuf v = {0, 1, 0};
    CHECK(semop(id, &v, 1) == 0);
    CHECK(status(c) == 0 && semctl(id, 0, GETVAL) == 0 && semctl(id, 0, GETNCNT) == 0);

    // SEM_UNDO is reverted at exit.
    c = fork();
    if (c == 0) {
        struct sembuf u = {2, 4, SEM_UNDO};
        _exit(semop(id, &u, 1) == 0 && semctl(id, 2, GETVAL) == 7 ? 0 : 1);
    }
    CHECK(status(c) == 0 && semctl(id, 2, GETVAL) == 3 && semctl(id, 2, GETPID) == c);

    // Leaving the IPC namespace applies SEM_UNDO there (Linux exit_sem).
    CHECK(semctl(id, 1, SETVAL, (union semun){.val = 0}) == 0);
    int up[2], down[2];
    CHECK(pipe(up) == 0 && pipe(down) == 0);
    c = fork();
    if (c == 0) {
        struct sembuf u = {1, 2, SEM_UNDO};
        char x;
        if (semop(id, &u, 1) != 0 || write(up[1], "a", 1) != 1 || read(down[0], &x, 1) != 1)
            _exit(1);
        if (unshare(CLONE_NEWIPC) != 0 || write(up[1], "b", 1) != 1 || read(down[0], &x, 1) != 1)
            _exit(2);
        _exit(0);
    }
    char x;
    CHECK(read(up[0], &x, 1) == 1 && semctl(id, 1, GETVAL) == 2);
    CHECK(write(down[1], "x", 1) == 1);
    CHECK(read(up[0], &x, 1) == 1 && semctl(id, 1, GETVAL) == 0);
    CHECK(write(down[1], "x", 1) == 1);
    CHECK(status(c) == 0 && semctl(id, 1, GETVAL) == 0);

    // Removal wakes waiters with EIDRM.
    c = fork();
    if (c == 0) {
        struct sembuf p = {0, -1, 0};
        _exit(semop(id, &p, 1) == -1 && errno == EIDRM ? 0 : 1);
    }
    for (int i = 0; i < 200 && semctl(id, 0, GETNCNT) != 1; i++)
        msleep(5);
    CHECK(semctl(id, 0, IPC_RMID) == 0);
    CHECK(status(c) == 0);
    CHECK(semctl(id, 0, GETVAL) == -1 && errno == EINVAL);
}

struct msg {
    long type;
    char text[64];
};

static void send(int q, long type, const char *s) {
    struct msg m = {type, ""};
    strcpy(m.text, s);
    CHECK(msgsnd(q, &m, strlen(s) + 1, 0) == 0);
}

static void t_msg(void) {
    int q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
    CHECK(q >= 0);
    struct msg m = {0, ""};
    CHECK(msgsnd(q, &m, 1, 0) == -1 && errno == EINVAL); // type 0
    send(q, 3, "three");
    send(q, 1, "one");
    send(q, 2, "two");
    send(q, 1, "uno");
    struct msqid_ds ds;
    CHECK(msgctl(q, IPC_STAT, &ds) == 0 && ds.msg_qnum == 4 && ds.msg_qbytes == 16384);
    CHECK(ds.msg_cbytes == 6 + 4 + 4 + 4 && ds.msg_lspid == getpid());
    CHECK(msgrcv(q, &m, sizeof m.text, 2, 0) == 4 && m.type == 2 && strcmp(m.text, "two") == 0);
    CHECK(msgrcv(q, &m, sizeof m.text, -2, 0) == 4 && strcmp(m.text, "one") == 0);
    CHECK(msgrcv(q, &m, sizeof m.text, 1, MSG_EXCEPT) == 6 && strcmp(m.text, "three") == 0);
    CHECK(msgrcv(q, &m, 2, 0, 0) == -1 && errno == E2BIG);
    CHECK(msgrcv(q, &m, 2, 0, MSG_NOERROR) == 2 && memcmp(m.text, "un", 2) == 0);
    CHECK(msgrcv(q, &m, sizeof m.text, 0, IPC_NOWAIT) == -1 && errno == ENOMSG);

    // A blocked receiver gets a later message.
    pid_t c = fork();
    if (c == 0) {
        struct msg r;
        _exit(msgrcv(q, &r, sizeof r.text, 7, 0) == 5 && strcmp(r.text, "late") == 0 ? 0 : 1);
    }
    msleep(50);
    send(q, 7, "late");
    CHECK(status(c) == 0);
    CHECK(msgctl(q, IPC_STAT, &ds) == 0 && ds.msg_qnum == 0 && ds.msg_lrpid == c);

    // A full queue blocks senders (or fails with IPC_NOWAIT).
    ds.msg_qbytes = 10;
    CHECK(msgctl(q, IPC_SET, &ds) == 0);
    send(q, 1, "123456789");
    CHECK(msgsnd(q, &m, 5, IPC_NOWAIT) == -1 && errno == EAGAIN);

    c = fork();
    if (c == 0) {
        struct msg r;
        _exit(msgrcv(q, &r, sizeof r.text, 9, 0) == -1 && errno == EIDRM ? 0 : 1);
    }
    msleep(50);
    CHECK(msgctl(q, IPC_RMID, 0) == 0);
    CHECK(status(c) == 0);
    CHECK(msgsnd(q, &m, 1, 0) == -1 && errno == EINVAL);
}

static void t_ns(void) {
    const key_t key = 0x4c590002;
    int id = msgget(key, IPC_CREAT | 0600);
    CHECK(id >= 0);
    char kbuf[16];
    snprintf(kbuf, sizeof kbuf, "%d", key);
    CHECK(file_has("/proc/sysvipc/msg", kbuf));
    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWIPC) != 0)
            _exit(2);
        if (msgget(key, 0) != -1 || errno != ENOENT)
            _exit(3);
        _exit(file_has("/proc/sysvipc/msg", kbuf) ? 4 : 0);
    }
    CHECK(status(c) == 0);
    CHECK(msgget(key, 0) == id && msgctl(id, IPC_RMID, 0) == 0);
}

// Ids in a new IPC namespace run 0, 1, 2 as Linux hands them out (cyclic
// indexes; the sequence part moves only when they wrap), each kind on its
// own, and a freed index is not reused straight away.
static void t_ids(void) {
    pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWIPC))
            _exit(1);
        int a = msgget(IPC_PRIVATE, 0600), b = msgget(IPC_PRIVATE, 0600);
        int d = msgget(IPC_PRIVATE, 0600);
        if (a != 0 || b != 1 || d != 2)
            _exit(2);
        if (msgctl(b, IPC_RMID, 0) || msgget(IPC_PRIVATE, 0600) != 3)
            _exit(3);
        if (shmget(IPC_PRIVATE, 4096, 0600) != 0 || semget(IPC_PRIVATE, 1, 0600) != 0)
            _exit(4);
        _exit(0);
    }
    CHECK(status(c) == 0);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    t_ids();
    t_shm();
    t_shm_perm();
    puts("shm ok");
    t_sem();
    puts("sem ok");
    t_msg();
    puts("msg ok");
    t_ns();
    CHECK(file_has("/proc/sys/kernel/shmmni", "4096"));
    puts("TEST PASS sysvipc");
    return 0;
}
