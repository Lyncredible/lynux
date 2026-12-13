// uretprobe(2)/uprobe(2) called outside a probe trampoline: SIGILL and
// EPROTO, as Linux. set/get_thread_area are not on x86-64 (ENOSYS).
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void child(const char *n, long nr) {
    pid_t c = fork();
    if (!c) {
        errno = 0;
        long r = syscall(nr, 0, 0, 0);
        int e = errno;
        printf("%s: %ld errno %d\n", n, r, e);
        _exit(0);
    }
    int s;
    waitpid(c, &s, 0);
    printf("%s: sig %d exit %d\n", n, WIFSIGNALED(s) ? WTERMSIG(s) : 0, WIFEXITED(s) ? WEXITSTATUS(s) : -1);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    child("uretprobe", 335);
    child("uprobe", 336);
    child("rseq_slice_yield", 471);
    child("set_thread_area", SYS_set_thread_area);
    child("get_thread_area", SYS_get_thread_area);
    puts("TEST PASS uprobe");
    return 0;
}
