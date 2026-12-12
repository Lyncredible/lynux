// Run the same static binary under Linux and Lynux.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdatomic.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/syscall.h>
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s errno=%d\n", __LINE__, #x, errno); exit(1); } } while (0)

static struct robust_list_head *head_of(pid_t tid) {
    struct robust_list_head *head = NULL;
    size_t size = 0;
    CHECK(syscall(SYS_get_robust_list, tid, &head, &size) == 0);
    CHECK(head && size == sizeof(*head));
    return head;
}

static void *owner(void *arg) {
    CHECK(!pthread_mutex_lock(arg));
    CHECK(head_of(0) == head_of(gettid()));
    return NULL;
}

static void recover(pthread_mutex_t *m) {
    CHECK(pthread_mutex_trylock(m) == EOWNERDEAD);
    CHECK(!pthread_mutex_consistent(m));
    CHECK(!pthread_mutex_unlock(m));
    CHECK(!pthread_mutex_lock(m));
    CHECK(!pthread_mutex_unlock(m));
    CHECK(!pthread_mutex_destroy(m));
}

// Simulate the userspace window between acquiring a mutex and linking
// it into the list. Keep the registration alive through thread exit.
struct pending_lock {
    struct robust_list_head head;
    struct robust_list entry;
    unsigned word;
};
static void *pending_owner(void *p) {
    struct pending_lock *m = p;
    m->head.list.next = &m->head.list;
    m->head.list_op_pending = &m->entry;
    m->head.futex_offset = offsetof(struct pending_lock, word) - offsetof(struct pending_lock, entry);
    m->word = gettid();
    CHECK(!syscall(SYS_set_robust_list, &m->head, sizeof m->head));
    return NULL;
}

static atomic_int ready;
static void *delayed_owner(void *p) {
    owner(p);
    atomic_store(&ready, gettid());
    usleep(100000);
    return NULL;
}

int main(void) {
    alarm(15);
    struct robust_list_head *orig = head_of(0), *out = NULL;
    CHECK(head_of(gettid()) == orig);
    size_t len = 0;
    CHECK(syscall(SYS_get_robust_list, -1, &out, &len) == -1 && errno == ESRCH);
    CHECK(syscall(SYS_get_robust_list, 0, NULL, &len) == -1 && errno == EFAULT);
    CHECK(len == sizeof(*out));
    CHECK(syscall(SYS_get_robust_list, 0, &out, NULL) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_set_robust_list, NULL, 1) == -1 && errno == EINVAL);
    CHECK(head_of(0) == orig);
    pthread_mutexattr_t a;
    pthread_mutex_t local;
    CHECK(!pthread_mutexattr_init(&a));
    CHECK(!pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST));
    CHECK(!pthread_mutex_init(&local, &a));
    pthread_t t;
    CHECK(!pthread_create(&t, NULL, owner, &local));
    CHECK(!pthread_join(t, NULL));
    recover(&local);

    struct pending_lock pending = {0};
    CHECK(!pthread_create(&t, NULL, pending_owner, &pending));
    CHECK(!pthread_join(t, NULL) && pending.word == FUTEX_OWNER_DIED);

    CHECK(!pthread_mutex_init(&local, &a));
    CHECK(!pthread_create(&t, NULL, delayed_owner, &local));
    while (!atomic_load(&ready)) sched_yield();
    struct timespec limit;
    CHECK(!clock_gettime(CLOCK_REALTIME, &limit));
    limit.tv_sec += 3;
    CHECK(pthread_mutex_timedlock(&local, &limit) == EOWNERDEAD);
    CHECK(!pthread_mutex_consistent(&local) && !pthread_mutex_unlock(&local));
    CHECK(!pthread_join(t, NULL) && !pthread_mutex_destroy(&local));

    pthread_mutex_t *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(shared != MAP_FAILED);
    CHECK(!pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED));
    for (int exec = 0; exec < 2; exec++) {
        CHECK(!pthread_mutex_init(shared, &a));
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) {
            owner(shared);
            if (exec) {
                execl("/bin/true", "true", (char *)0);
                _exit(2);
            }
            _exit(0);
        }
        int status;
        CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
        recover(shared);
    }
    puts("TEST PASS robust");
}
