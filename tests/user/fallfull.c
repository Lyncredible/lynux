// fallocate of more memory than there is, by an ordinary user.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define P 4096l
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/t", 0755), mount("t", "/t", "tmpfs", 0, "size=16m"), chmod("/t", 01777); puts("case: a reservation, then growing below it"); struct stat s; int st;
    if (!fork()) { int f = open("/t/f", O_CREAT | O_RDWR, 0600); fallocate(f, 1, 0, 34 * P); static const int n[] = {20, 32, 33, 33, 32, 40}; for (int i = 0; i < 6; i++) ftruncate(f, n[i] * P), fstat(f, &s), printf("  %d pages: blocks %ld\n", n[i], (long)s.st_blocks / 8); _exit(0); } wait(0);
    puts("case: too much"); fflush(stdout); int k = fork();
    if (!k) { setgid(1000), setuid(1000); int f = memfd_create("m", 0); int r = fallocate(f, 0, 0, 1l << 40); fstat(f, &s); if (r < 0 && s.st_size == 0 && s.st_blocks == 0) _exit(0); _exit(1); }
    waitpid(k, &st, 0); printf("  refused or killed: %s\n", st == 0 || WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL ? "yes" : "no"); if (!fork()) { char *p = mmap(0, 64 << 20, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); memset(p, 1, 64 << 20); puts("  memory is back"); fflush(stdout); _exit(0); } wait(0);
    puts("TEST PASS fallfull"); return 0;
}
