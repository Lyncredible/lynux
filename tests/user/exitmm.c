// An exited child gives up its address space before its parent can see
// the exit (Linux exit_mm): shared memory attachments end and a zombie
// has no mappings, even while a tracer holds it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)

static int nattch(int id) {
    struct shmid_ds ds;
    CHECK(shmctl(id, IPC_STAT, &ds) == 0);
    return ds.shm_nattch;
}

static long maps_size(int pid) {
    char path[64], buf[4096];
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    long n = read(fd, buf, sizeof buf);
    close(fd);
    return n;
}

static void run(int traced) {
    int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    CHECK(id >= 0);
    char *p = shmat(id, 0, 0);
    CHECK(p != (void *)-1 && nattch(id) == 1);
    int c = fork();
    if (c == 0) {
        if (traced) {
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            raise(SIGSTOP);
        }
        _exit(7);
    }
    if (traced) {
        int st;
        CHECK(waitpid(c, &st, 0) == c && WIFSTOPPED(st));
        CHECK(ptrace(PTRACE_CONT, c, 0, 0) == 0);
    }
    siginfo_t si;
    CHECK(waitid(P_PID, c, &si, WEXITED | WNOWAIT) == 0 && si.si_status == 7);
    CHECK(nattch(id) == 1);
    CHECK(maps_size(c) == 0);
    CHECK(waitpid(c, 0, 0) == c);
    CHECK(shmdt(p) == 0 && nattch(id) == 0);
    CHECK(shmctl(id, IPC_RMID, 0) == 0);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    run(0);
    puts("child ok");
    run(1);
    puts("traced ok");
    puts("TEST PASS exitmm");
    return 0;
}
