// Broad syscall regression test. Prints "TEST PASS basic" on success.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <poll.h>
#include <sched.h>
#include <semaphore.h>
#include <sys/signalfd.h>
#include <poll.h>
#include <stdint.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <stdint.h>
#include <unistd.h>

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); failures++; } } while (0)

static void t_files(void) {
    mkdir("/tmp/t", 0755);
    int fd = open("/tmp/t/a", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(write(fd, "hello world", 11) == 11);
    CHECK(lseek(fd, 6, SEEK_SET) == 6);
    char buf[32] = {0};
    CHECK(read(fd, buf, sizeof buf) == 5 && !strcmp(buf, "world"));
    CHECK(pread(fd, buf, 5, 0) == 5 && !memcmp(buf, "hello", 5));
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 11 && S_ISREG(st.st_mode));
    close(fd);
    CHECK(rename("/tmp/t/a", "/tmp/t/b") == 0);
    CHECK(access("/tmp/t/a", F_OK) == -1 && errno == ENOENT);
    CHECK(symlink("b", "/tmp/t/l") == 0);
    CHECK(readlink("/tmp/t/l", buf, sizeof buf) == 1 && buf[0] == 'b');
    CHECK(stat("/tmp/t/l", &st) == 0 && st.st_size == 11);
    CHECK(link("/tmp/t/b", "/tmp/t/h") == 0);
    CHECK(stat("/tmp/t/h", &st) == 0 && st.st_nlink == 2);
    DIR *d = opendir("/tmp/t");
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) n++;
    closedir(d);
    CHECK(n == 5);
    CHECK(chdir("/tmp/t") == 0);
    CHECK(getcwd(buf, sizeof buf) && !strcmp(buf, "/tmp/t"));
    CHECK(unlink("h") == 0 && unlink("l") == 0 && unlink("b") == 0);
    CHECK(chdir("/") == 0 && rmdir("/tmp/t") == 0);
    CHECK(open("/nonexistent", O_RDONLY) == -1 && errno == ENOENT);
    fd = open("/tmp/x", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0);
    CHECK(open("/tmp/x", O_CREAT | O_EXCL | O_WRONLY, 0600) == -1 && errno == EEXIST);
    FILE *f = fdopen(fd, "w");
    fprintf(f, "%d\n", 42);
    fclose(f);
    f = fopen("/tmp/x", "r");
    int v = 0;
    CHECK(fscanf(f, "%d", &v) == 1 && v == 42);
    fclose(f);
    unlink("/tmp/x");
}

// Process-shared futexes/semaphores in MAP_SHARED memory wake across processes.
static void t_shared_futex(void) {
    sem_t *sem = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(sem != MAP_FAILED && sem_init(sem, 1, 0) == 0);
    int *flag = (int *)(sem + 1);
    pid_t c = fork();
    if (c == 0) {
        // Blocks in FUTEX_WAIT (shared) until the parent posts.
        _exit(sem_wait(sem) == 0 && *flag == 7 ? 0 : 1);
    }
    usleep(100000);
    *flag = 7;
    CHECK(sem_post(sem) == 0);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    munmap(sem, 4096);
}

// signalfd: blocked SIGCHLD (default-ignored) is queued and reported with details.
static int sfd_reader;
static void *sfd_thread(void *a) {
    (void)a;
    struct signalfd_siginfo si;
    if (read(sfd_reader, &si, sizeof si) != sizeof si) return (void *)-1L;
    return (void *)(long)si.ssi_signo;
}

static void t_signalfd(void) {
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGCHLD);
    sigaddset(&m, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &m, NULL) == 0);
    int fd = signalfd(-1, &m, SFD_NONBLOCK | SFD_CLOEXEC);
    CHECK(fd >= 0);
    struct signalfd_siginfo si;
    CHECK(read(fd, &si, sizeof si) == -1 && errno == EAGAIN);
    pid_t c = fork();
    if (c == 0) _exit(7);
    struct pollfd p = {fd, POLLIN, 0};
    CHECK(poll(&p, 1, 5000) == 1 && (p.revents & POLLIN));
    CHECK(read(fd, &si, sizeof si) == sizeof si && si.ssi_signo == SIGCHLD);
    CHECK(si.ssi_code == CLD_EXITED && si.ssi_pid == (uint32_t)c && si.ssi_status == 7);
    int st;
    CHECK(waitpid(c, &st, 0) == c);
    kill(getpid(), SIGUSR1);
    CHECK(read(fd, &si, sizeof si) == sizeof si && si.ssi_signo == SIGUSR1);
    close(fd);
    // Blocking reads where the signal arrives after the read has started:
    // from another process, and in a second thread (signal blocked in all).
    int bfd = signalfd(-1, &m, SFD_CLOEXEC);
    CHECK(bfd >= 0);
    c = fork();
    if (c == 0) {
        usleep(50000);
        kill(getppid(), SIGUSR1);
        _exit(0);
    }
    CHECK(read(bfd, &si, sizeof si) == sizeof si && si.ssi_signo == SIGUSR1);
    CHECK(read(bfd, &si, sizeof si) == sizeof si && si.ssi_signo == SIGCHLD); // the child's exit
    CHECK(waitpid(c, &st, 0) == c);
    pthread_t th;
    sfd_reader = bfd;
    CHECK(pthread_create(&th, NULL, sfd_thread, NULL) == 0);
    usleep(50000);
    kill(getpid(), SIGUSR1);
    void *r;
    CHECK(pthread_join(th, &r) == 0 && (long)r == SIGUSR1);
    close(bfd);
    CHECK(sigprocmask(SIG_UNBLOCK, &m, NULL) == 0);
}

static void t_prio(void) {
    CHECK(setpriority(PRIO_PROCESS, 0, 5) == 0);
    errno = 0;
    CHECK(getpriority(PRIO_PROCESS, 0) == 5 && errno == 0);
    pid_t c = fork();
    if (c == 0) {
        setpgid(0, 0);
        pause();
        _exit(0);
    }
    setpgid(c, c);
    CHECK(setpriority(PRIO_PGRP, c, 7) == 0);
    CHECK(getpriority(PRIO_PROCESS, c) == 7 && getpriority(PRIO_PROCESS, 0) == 5);
    CHECK(getpriority(PRIO_PGRP, 99999) == -1 && errno == ESRCH);
    CHECK(getpriority(PRIO_USER, 1234) == -1 && errno == ESRCH);
    errno = 0;
    CHECK(getpriority(PRIO_USER, 0) == 5 && errno == 0); // min nice over all processes
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
    struct sched_param sp = {0};
    CHECK(sched_getscheduler(0) == SCHED_OTHER);
    CHECK(sched_setscheduler(0, SCHED_OTHER, &sp) == 0);
    CHECK(sched_setscheduler(0, SCHED_BATCH, &sp) == 0 && sched_getscheduler(0) == SCHED_BATCH);
    CHECK(sched_setscheduler(0, SCHED_IDLE, &sp) == 0 && sched_getscheduler(0) == SCHED_IDLE);
    CHECK(sched_setscheduler(0, SCHED_OTHER, &sp) == 0); // root may leave SCHED_IDLE
    setpriority(PRIO_PROCESS, 0, 0);
}

static void t_eventfd(void) {
    int e = eventfd(5, EFD_NONBLOCK);
    CHECK(e >= 0);
    uint64_t v = 0;
    CHECK(read(e, &v, 0) == -1 && errno == EINVAL);
    CHECK(read(e, &v, 4) == -1 && errno == EINVAL);
    CHECK(write(e, &v, 0) == -1 && errno == EINVAL);
    CHECK(read(e, &v, 8) == 8 && v == 5); // rejected reads left the counter intact
    CHECK(read(e, &v, 8) == -1 && errno == EAGAIN);
    v = 3;
    CHECK(write(e, &v, 8) == 8);
    close(e);
    e = eventfd(2, EFD_SEMAPHORE);
    CHECK(read(e, &v, 8) == 8 && v == 1 && read(e, &v, 8) == 8 && v == 1);
    close(e);
}

static void t_at(void) {
    // Absolute paths ignore dirfd, even an invalid one.
    CHECK(faccessat(12345, "/bin/hello", F_OK, 0) == 0);
    int fd = openat(12345, "/tmp/abs", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0);
    close(fd);
    CHECK(unlinkat(-7, "/tmp/abs", 0) == 0);
    int dfd = open("/bin", O_RDONLY | O_DIRECTORY);
    struct stat st;
    CHECK(fstatat(dfd, "hello", &st, 0) == 0);
    CHECK(fstatat(9999, "hello", &st, 0) == -1 && errno == EBADF);
    close(dfd);
    // O_CREAT through a dangling symlink with an absolute target.
    CHECK(mkdir("/tmp/dl", 0755) == 0);
    CHECK(symlink("/tmp/abs_target", "/tmp/dl/l") == 0);
    fd = open("/tmp/dl/l", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0);
    close(fd);
    CHECK(access("/tmp/abs_target", F_OK) == 0);
    CHECK(symlink("rel_target", "/tmp/dl/r") == 0);
    fd = open("/tmp/dl/r", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0);
    close(fd);
    CHECK(access("/tmp/dl/rel_target", F_OK) == 0);
    // FIFO opened O_RDWR: no blocking, reads its own writes.
    CHECK(mkfifo("/tmp/fifo", 0644) == 0);
    fd = open("/tmp/fifo", O_RDWR);
    CHECK(fd >= 0);
    CHECK(write(fd, "ab", 2) == 2);
    char b[2];
    CHECK(read(fd, b, 2) == 2 && b[0] == 'a');
    close(fd);
    fd = open("/tmp/fifo", O_RDWR | O_NONBLOCK);
    CHECK(fd >= 0 && read(fd, b, 1) == -1 && errno == EAGAIN);
    close(fd);
    // A blocked reader's open completes even if the writer already wrote and closed.
    pid_t c = fork();
    if (c == 0) {
        int r = open("/tmp/fifo", O_RDONLY);
        char x[4] = {0};
        _exit(r >= 0 && read(r, x, 4) == 2 && x[0] == 'h' ? 0 : 1);
    }
    usleep(100000);
    fd = open("/tmp/fifo", O_WRONLY);
    CHECK(fd >= 0 && write(fd, "hi", 2) == 2);
    close(fd);
    int wst;
    CHECK(waitpid(c, &wst, 0) == c && WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    unlink("/tmp/fifo");
}

static void t_mmap(void) {
    char *p = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    p[0] = 1; p[(1 << 20) - 1] = 2;
    CHECK(mprotect(p, 4096, PROT_READ) == 0);
    CHECK(munmap(p, 1 << 20) == 0);
    int fd = open("/tmp/m", O_CREAT | O_RDWR, 0644);
    CHECK(ftruncate(fd, 8192) == 0);
    char *s = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(s != MAP_FAILED);
    strcpy(s + 4096, "shared");
    char buf[8] = {0};
    CHECK(pread(fd, buf, 6, 4096) == 6 && !strcmp(buf, "shared"));
    munmap(s, 8192);
    close(fd);
    unlink("/tmp/m");
    // shared anon across fork
    int *sh = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    *sh = 0;
    pid_t c = fork();
    if (c == 0) { *sh = 1234; _exit(0); }
    waitpid(c, 0, 0);
    CHECK(*sh == 1234);
    // COW: private memory diverges
    int local = 5;
    c = fork();
    if (c == 0) { local = 6; _exit(local); }
    int st;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 6 && local == 5);
}

static void t_proc(void) {
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    pid_t c = fork();
    if (c == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        execl("/bin/hello", "hello", "arg", (char *)0);
        _exit(127);
    }
    close(pfd[1]);
    char buf[256] = {0};
    int n = 0, r;
    while ((r = read(pfd[0], buf + n, sizeof buf - 1 - n)) > 0) n += r;
    close(pfd[0]);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(strstr(buf, "argc=2") != 0);
    CHECK(waitpid(-1, &st, WNOHANG) == -1 && errno == ECHILD);
    c = vfork();
    if (c == 0) _exit(3);
    CHECK(waitpid(c, &st, 0) == c && WEXITSTATUS(st) == 3);
    CHECK(getppid() >= 0 && getpid() == 1);
}

static volatile int got;
static void handler(int s) { got = s; }
static sigjmp_buf jb;
static void segv(int s) { (void)s; siglongjmp(jb, 1); }

static void t_signals(void) {
    struct sigaction sa = {0};
    sa.sa_handler = handler;
    sigaction(SIGUSR1, &sa, 0);
    kill(getpid(), SIGUSR1);
    CHECK(got == SIGUSR1);
    sigset_t m, old;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR1);
    sigprocmask(SIG_BLOCK, &m, &old);
    got = 0;
    raise(SIGUSR1);
    CHECK(got == 0);
    sigprocmask(SIG_SETMASK, &old, 0);
    CHECK(got == SIGUSR1);
    signal(SIGSEGV, segv);
    if (!sigsetjmp(jb, 1)) { *(volatile int *)8 = 1; CHECK(0); }
    pid_t c = fork();
    if (c == 0) { pause(); _exit(0); }
    kill(c, SIGTERM);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);
    // alarm interrupts a blocking read
    signal(SIGALRM, handler);
    int pfd[2];
    pipe(pfd);
    got = 0;
    sa.sa_flags = 0;
    sigaction(SIGALRM, &sa, 0);
    alarm(1);
    char b;
    CHECK(read(pfd[0], &b, 1) == -1 && errno == EINTR && got == SIGALRM);
    close(pfd[0]); close(pfd[1]);
    signal(SIGPIPE, SIG_IGN);
    pipe(pfd);
    close(pfd[0]);
    CHECK(write(pfd[1], "x", 1) == -1 && errno == EPIPE);
    close(pfd[1]);
}

static int counter;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static void *worker(void *a) {
    for (int i = 0; i < 10000; i++) { pthread_mutex_lock(&mu); counter++; pthread_mutex_unlock(&mu); }
    return a;
}

static void t_threads(void) {
    pthread_t th[4];
    for (int i = 0; i < 4; i++) pthread_create(&th[i], 0, worker, (void *)(long)i);
    for (int i = 0; i < 4; i++) { void *r; pthread_join(th[i], &r); CHECK((long)r == i); }
    CHECK(counter == 40000);
}

static void t_misc(void) {
    struct utsname u;
    CHECK(uname(&u) == 0 && !strcmp(u.sysname, "Linux"));
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    struct timespec d = {0, 20 * 1000 * 1000};
    nanosleep(&d, 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    CHECK(ms >= 19 && ms < 200);
    struct timeval tv;
    gettimeofday(&tv, 0);
    CHECK(tv.tv_sec > 1700000000);
    int pfd[2];
    pipe(pfd);
    struct pollfd p = {pfd[0], POLLIN, 0};
    CHECK(poll(&p, 1, 10) == 0);
    write(pfd[1], "x", 1);
    CHECK(poll(&p, 1, 10) == 1 && (p.revents & POLLIN));
    close(pfd[0]); close(pfd[1]);
    int fd = open("/dev/urandom", O_RDONLY);
    unsigned long r1 = 0, r2 = 0;
    read(fd, &r1, 8); read(fd, &r2, 8);
    CHECK(r1 != r2);
    close(fd);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    t_files();
    t_at();
    t_eventfd();
    t_prio();
    t_signalfd();
    t_shared_futex();
    t_mmap();
    t_proc();
    t_signals();
    t_threads();
    t_misc();
    if (failures) { printf("%d failures\n", failures); return 1; }
    printf("TEST PASS basic\n");
    return 0;
}
